//! DWARF symbolication of the engine's frames, Rust/C++ demangling, per-process backtrace cache, and guest
//! `SYS_backtrace` / `SYS_backtrace_symbolize` encoding (`SUB-2567`; `docs/abi.md` §15).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use wasmos_abi::Errno;
use wasmos_abi::backtrace::{
    BACKTRACE_SYM_FLAG_HAS_DWARF, BACKTRACE_SYM_FLAG_INLINED, BACKTRACE_SYM_FLAG_TRUNCATED,
    BacktraceSym, MAX_BACKTRACE_FRAMES, WasmFramePc,
};
use wasmos_kernel::crash::{CrashFrame, CrashFrameKind};
use wasmos_kernel::mem::GuestMemory;
use wasmos_wasm_engine::{Frame, Module};

use crate::symbols::{Lines, ModuleSymbols};

/// The most frames of compiled code the engine captures per trap or for a backtrace.
pub(crate) const ENGINE_BACKTRACE_MAX_FRAMES: usize = 128;

/// Maximum unique `(pc -> CrashFrame)` symbolication entries retained per live process for
/// `SYS_backtrace_symbolize` lookups (bounded to prevent unbounded host growth, Invariant I1).
const MAX_PROCESS_BACKTRACE_CACHE: usize = 2_048;

/// Registered Wasm [`Module`] entry for one live process, used to resolve `FrameInfo::module()`
/// back to its guest executable or shared-library path and compact `module_id`.
#[derive(Clone)]
pub(crate) struct ProcessModuleEntry {
    pub(crate) id: u16,
    pub(crate) path: String,
    pub(crate) module: Module,
}

/// Bounded per-process FIFO cache mapping packed [`WasmFramePc`] tokens returned by
/// `SYS_backtrace` to their symbolized [`CrashFrame`] metadata.
#[derive(Default)]
pub(crate) struct ProcessBacktraceCache {
    entries: BTreeMap<u64, CrashFrame>,
    order: VecDeque<u64>,
}

impl ProcessBacktraceCache {
    pub(crate) fn insert(&mut self, pc: u64, frame: CrashFrame) {
        if let Some(existing) = self.entries.get_mut(&pc) {
            *existing = frame;
            return;
        }
        while self.entries.len() >= MAX_PROCESS_BACKTRACE_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(pc, frame);
        self.order.push_back(pc);
    }

    #[must_use]
    pub(crate) fn get(&self, pc: u64) -> Option<&CrashFrame> {
        self.entries.get(&pc)
    }
}

/// Demangles a Rust (v0 / legacy) or Itanium C++ symbol name, falling back to the original string.
#[must_use]
pub fn demangle_symbol(raw: &str) -> String {
    if let Ok(demangled) = rustc_demangle::try_demangle(raw) {
        return format!("{demangled:#}");
    }
    if raw.starts_with("_Z") || raw.starts_with("__Z") {
        let candidate = raw
            .strip_prefix('_')
            .filter(|s| s.starts_with("_Z"))
            .unwrap_or(raw);
        if let Ok(sym) = cpp_demangle::Symbol::new(candidate) {
            if let Ok(demangled) = sym.demangle() {
                return demangled;
            }
        }
    }
    raw.to_string()
}

/// The process's module a frame is in, with its number and its path in backtraces.
fn module_of(modules: &[ProcessModuleEntry], id: Option<u64>) -> Option<&ProcessModuleEntry> {
    let id = id?;
    modules.iter().find(|entry| entry.module.id() == id)
}

/// The frames of a trap or of a backtrace (`frames`, innermost first, as the engine gives
/// them) as the kernel reports them: each with the name of its function, its offsets and,
/// where the module's file has debugging information, its lines, one entry for the function
/// and one for each function inlined there. With each the number the guest is given for it.
/// `link` is the link register at a trap, which names a caller that native code has in no
/// frame (`crate::native_frames`).
#[must_use]
pub(crate) fn symbolize_wasm_backtrace(
    frames: &[Frame],
    link: Option<u64>,
    modules: &[ProcessModuleEntry],
    fallback_exe: &str,
    max_entries: usize,
) -> (Vec<(u64, CrashFrame)>, bool) {
    let mut out = Vec::new();
    let mut truncated = frames.len() >= ENGINE_BACKTRACE_MAX_FRAMES;
    // The debugging information of a module is read once for all of its frames.
    let mut lines: BTreeMap<u64, Option<Lines<'_>>> = BTreeMap::new();

    for shown in crate::native_frames::shown(frames, modules, link) {
        let entry = module_of(modules, shown.module);
        let symbols = entry.and_then(|entry| ModuleSymbols::of(&entry.module));
        let (module_id, module_path) = match entry {
            Some(entry) if !entry.path.is_empty() => (entry.id, entry.path.clone()),
            Some(entry) => (entry.id, fallback_exe.to_string()),
            None => (0, fallback_exe.to_string()),
        };
        let func_index = shown.func_index();
        let location = shown.location;
        let module_offset = location.map(u64::from);
        let func_offset = shown.func_offset(symbols);
        let (pc_offset, is_func_index) = match location {
            Some(off) => (off, false),
            None => (func_index, true),
        };
        let module_lines = match (symbols, shown.module) {
            (Some(symbols), Some(id)) => lines.entry(id).or_insert_with(|| symbols.lines()).as_ref(),
            _ => None,
        };
        let sources = match (module_lines, location) {
            (Some(lines), Some(location)) => lines.at(location),
            _ => Vec::new(),
        };
        let own_name = || shown.func_name(symbols).map(str::to_string);
        if sources.is_empty() {
            if out.len() >= max_entries {
                truncated = true;
                break;
            }
            let raw_name = own_name();
            let func_name = raw_name.as_deref().map(demangle_symbol);
            let pc = WasmFramePc { module_id, inline_idx: 0, offset: pc_offset, is_func_index }.encode();
            out.push((
                pc,
                CrashFrame {
                    kind: CrashFrameKind::Wasm,
                    module: Some(module_path),
                    func_index: Some(func_index),
                    func_name,
                    raw_name,
                    file: None,
                    line: None,
                    column: None,
                    module_offset,
                    func_offset,
                    inlined: false,
                    has_dwarf: false,
                },
            ));
            continue;
        }
        let count = sources.len();
        for (index, source) in sources.into_iter().enumerate() {
            if out.len() >= max_entries {
                truncated = true;
                break;
            }
            let is_outermost = index.saturating_add(1) == count;
            let raw_name = source.name.or_else(|| is_outermost.then(own_name).flatten());
            let func_name = raw_name.as_deref().map(demangle_symbol);
            let inline_idx = u8::try_from(index).unwrap_or(u8::MAX);
            let pc = WasmFramePc { module_id, inline_idx, offset: pc_offset, is_func_index }.encode();
            out.push((
                pc,
                CrashFrame {
                    kind: CrashFrameKind::Wasm,
                    module: Some(module_path.clone()),
                    func_index: Some(func_index),
                    func_name,
                    raw_name,
                    file: source.file,
                    line: source.line,
                    column: source.column,
                    module_offset,
                    func_offset,
                    inlined: !is_outermost,
                    has_dwarf: true,
                },
            ));
        }
    }

    (out, truncated)
}

fn append_cstr_bounded(
    buf: &mut Vec<u8>,
    cap: usize,
    text: Option<&str>,
    truncated: &mut bool,
) -> u32 {
    let Some(s) = text.filter(|s| !s.is_empty()) else {
        return 0;
    };
    let start = buf.len();
    let remaining = cap.saturating_sub(start);
    if remaining < 2 {
        *truncated = true;
        return 0;
    }
    let max_text = remaining.saturating_sub(1);
    let bytes = s.as_bytes();
    let write_len = if bytes.len() <= max_text {
        bytes.len()
    } else {
        *truncated = true;
        let mut cut = max_text;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        cut
    };
    if let Some(slice) = bytes.get(..write_len) {
        buf.extend_from_slice(slice);
    }
    buf.push(0);
    u32::try_from(start).unwrap_or(0)
}

/// Encodes `frame` into the `linux.SYS_backtrace_symbolize` wire layout (`BacktraceSym` 48-byte
/// header + NUL-terminated UTF-8 strings) and writes it into guest memory.
pub(crate) fn write_backtrace_sym_to_guest(
    mem: &mut dyn GuestMemory,
    frame: &CrashFrame,
    out_buf: u64,
    out_cap: i64,
) -> Result<i64, Errno> {
    if out_cap < 0 {
        return Err(Errno::Einval);
    }
    let display_sym = frame.display_symbol();
    let module_str = frame.module.as_deref().filter(|s| !s.is_empty());
    let file_str = frame.file.as_deref().filter(|s| !s.is_empty());
    let required = BacktraceSym::BYTES
        .saturating_add(module_str.map_or(0, |s| s.len().saturating_add(1)))
        .saturating_add(display_sym.len().saturating_add(1))
        .saturating_add(file_str.map_or(0, |s| s.len().saturating_add(1)));

    if out_cap == 0 {
        return Ok(i64::try_from(required).unwrap_or(i64::MAX));
    }
    let cap = usize::try_from(out_cap).map_err(|_| Errno::Einval)?;
    if cap < BacktraceSym::BYTES {
        return Err(Errno::Einval);
    }
    if out_buf == 0 {
        return Err(Errno::Efault);
    }

    let capped_alloc = cap.min(required).max(BacktraceSym::BYTES);
    let mut payload = vec![0_u8; BacktraceSym::BYTES];
    payload.reserve(capped_alloc.saturating_sub(BacktraceSym::BYTES));

    let mut truncated = false;
    let module_off = append_cstr_bounded(&mut payload, cap, module_str, &mut truncated);
    let symbol_off = append_cstr_bounded(&mut payload, cap, Some(display_sym.as_str()), &mut truncated);
    let file_off = append_cstr_bounded(&mut payload, cap, file_str, &mut truncated);

    let mut flags = 0_u32;
    if frame.has_dwarf {
        flags |= BACKTRACE_SYM_FLAG_HAS_DWARF;
    }
    if frame.inlined {
        flags |= BACKTRACE_SYM_FLAG_INLINED;
    }
    if truncated {
        flags |= BACKTRACE_SYM_FLAG_TRUNCATED;
    }

    let hdr = BacktraceSym {
        size: u32::try_from(BacktraceSym::BYTES).unwrap_or(48),
        flags,
        module_offset: frame.module_offset.unwrap_or(0),
        func_offset: frame.func_offset.unwrap_or(0),
        func_index: frame.func_index.unwrap_or(0),
        line: frame.line.unwrap_or(0),
        column: frame.column.unwrap_or(0),
        module_off,
        symbol_off,
        file_off,
    };
    if let Some(hdr_slot) = payload.get_mut(..BacktraceSym::BYTES) {
        hdr_slot.copy_from_slice(&hdr.encode());
    }

    mem.write_bytes(out_buf, &payload)?;
    Ok(i64::try_from(payload.len()).unwrap_or(i64::MAX))
}

/// Handles `linux.SYS_backtrace(out_pcs, max_frames, skip_frames)` using a live [`WasmBacktrace`].
pub(crate) fn exec_sys_backtrace_args(
    os: &crate::os::Os,
    pid: i32,
    exe_path: &str,
    frames: &[Frame],
    mem: &mut dyn GuestMemory,
    args: &[u64],
) -> i64 {
    let out_pcs = args.first().copied().unwrap_or(0);
    let max_frames =
        i32::from_ne_bytes((args.get(1).copied().unwrap_or(0) as u32).to_ne_bytes());
    let skip_frames =
        i32::from_ne_bytes((args.get(2).copied().unwrap_or(0) as u32).to_ne_bytes());
    exec_sys_backtrace(os, pid, exe_path, frames, mem, out_pcs, max_frames, skip_frames)
        .unwrap_or_else(Errno::to_syscall_ret)
}

#[allow(clippy::too_many_arguments)]
fn exec_sys_backtrace(
    os: &crate::os::Os,
    pid: i32,
    exe_path: &str,
    frames: &[Frame],
    mem: &mut dyn GuestMemory,
    out_pcs: u64,
    max_frames: i32,
    skip_frames: i32,
) -> Result<i64, Errno> {
    if max_frames < 0 || skip_frames < 0 {
        return Err(Errno::Einval);
    }
    let skip = usize::try_from(skip_frames).map_err(|_| Errno::Einval)?;
    let max_want = usize::try_from(max_frames)
        .map_err(|_| Errno::Einval)?
        .min(MAX_BACKTRACE_FRAMES);
    let modules = os.process_modules(pid);
    let (all_pairs, _) = symbolize_wasm_backtrace(frames, None, &modules, exe_path, MAX_BACKTRACE_FRAMES);
    let available = all_pairs.get(skip..).unwrap_or(&[]);
    if max_want == 0 {
        return Ok(i64::try_from(available.len()).unwrap_or(i64::MAX));
    }
    if out_pcs == 0 {
        return Err(Errno::Efault);
    }
    let emit_count = available.len().min(max_want);
    let emit_slice = available.get(..emit_count).unwrap_or(&[]);
    let mut raw = Vec::with_capacity(emit_count.saturating_mul(8));
    for (pc, _) in emit_slice {
        raw.extend_from_slice(&pc.to_le_bytes());
    }
    mem.write_bytes(out_pcs, &raw)?;
    os.cache_backtrace_frames(pid, emit_slice);
    Ok(i64::try_from(emit_count).unwrap_or(i64::MAX))
}

/// Handles `linux.SYS_backtrace_symbolize(pc, out_buf, out_cap)`.
pub(crate) fn exec_sys_backtrace_symbolize_args(
    os: &crate::os::Os,
    pid: i32,
    mem: &mut dyn GuestMemory,
    args: &[u64],
) -> i64 {
    let pc = args.first().copied().unwrap_or(0);
    let out_buf = args.get(1).copied().unwrap_or(0);
    let out_cap = i64::from_ne_bytes(args.get(2).copied().unwrap_or(0).to_ne_bytes());
    if out_cap < 0 {
        return Errno::Einval.to_syscall_ret();
    }
    let Some(frame) = os.lookup_backtrace_frame(pid, pc) else {
        return Errno::Enoent.to_syscall_ret();
    };
    write_backtrace_sym_to_guest(mem, &frame, out_buf, out_cap)
        .unwrap_or_else(Errno::to_syscall_ret)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_kernel::mem::VecGuestMem;

    use super::*;

    #[test]
    fn demangles_rust_cpp_and_plain_c_symbols() {
        assert_eq!(
            demangle_symbol("_ZN4core3ops8function6FnOnce9call_once17h1234567890abcdefE"),
            "core::ops::function::FnOnce::call_once"
        );
        assert_eq!(
            demangle_symbol("_ZN5myapp6Widget4boomEi"),
            "myapp::Widget::boom(int)"
        );
        assert_eq!(demangle_symbol("plain_c_fn"), "plain_c_fn");
    }

    #[test]
    fn backtrace_sym_writer_handles_query_full_and_truncated_buffers() {
        let frame = CrashFrame {
            kind: CrashFrameKind::Wasm,
            module: Some("/bin/app".to_string()),
            func_index: Some(5),
            func_name: Some("myapp::boom".to_string()),
            raw_name: Some("_ZN5myapp4boomEv".to_string()),
            file: Some("src/boom.cpp".to_string()),
            line: Some(19),
            column: Some(4),
            module_offset: Some(0x200),
            func_offset: Some(0x14),
            inlined: true,
            has_dwarf: true,
        };
        let mut mem = VecGuestMem::new(4096);
        let req = write_backtrace_sym_to_guest(&mut mem, &frame, 0, 0)
            .unwrap_or_else(|e| panic!("query failed: {e:?}"));
        assert_eq!(req, 48 + 9 + 12 + 13);
        assert_eq!(write_backtrace_sym_to_guest(&mut mem, &frame, 0x100, 32), Err(Errno::Einval));
        assert_eq!(write_backtrace_sym_to_guest(&mut mem, &frame, 0, 128), Err(Errno::Efault));

        let written = write_backtrace_sym_to_guest(&mut mem, &frame, 0x100, 256)
            .unwrap_or_else(|e| panic!("full write failed: {e:?}"));
        assert_eq!(written, req);
        let raw = mem
            .read_bytes(0x100, u64::try_from(written).unwrap_or(0))
            .unwrap_or_else(|e| panic!("read: {e:?}"));
        let hdr = BacktraceSym::decode(&raw).unwrap_or_else(|e| panic!("decode: {e:?}"));
        assert_eq!(hdr.flags, BACKTRACE_SYM_FLAG_HAS_DWARF | BACKTRACE_SYM_FLAG_INLINED);
        assert_eq!((hdr.line, hdr.column, hdr.func_index), (19, 4, 5));

        let read_z = |off: u32| -> String {
            let start = usize::try_from(off).unwrap_or(0);
            let tail = raw.get(start..).unwrap_or(&[]);
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            String::from_utf8_lossy(tail.get(..end).unwrap_or(&[])).into_owned()
        };
        assert_eq!(read_z(hdr.module_off), "/bin/app");
        assert_eq!(read_z(hdr.symbol_off), "myapp::boom");
        assert_eq!(read_z(hdr.file_off), "src/boom.cpp");

        let trunc_len = write_backtrace_sym_to_guest(&mut mem, &frame, 0x400, 60)
            .unwrap_or_else(|e| panic!("trunc write: {e:?}"));
        assert!(trunc_len <= 60);
        let raw_t = mem
            .read_bytes(0x400, u64::try_from(trunc_len).unwrap_or(0))
            .unwrap_or_else(|e| panic!("read trunc: {e:?}"));
        let hdr_t = BacktraceSym::decode(&raw_t).unwrap_or_else(|e| panic!("decode trunc: {e:?}"));
        assert_ne!(hdr_t.flags & BACKTRACE_SYM_FLAG_TRUNCATED, 0);
    }
}
