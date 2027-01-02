//! Guest memory is read and written in one place (`docs/arch.md` I6, §5.3, §6.2, §11.2,
//! §11.3; `docs/arch-plan.md` M3-04, M6-02).
//!
//! A process memory has pages host code may not touch, and shared pages another vCPU changes
//! while host code reads them. So the kernel's side reaches guest memory only through
//! `ProcMem` / `GuestView` in `crates/vm/src/guest_mem.rs`, which refuse the null page and go
//! to `hostmem`'s permission-checked, race-tolerant copies and word operations. The engine's
//! own accessors (`Memory::read`, `Memory::write`, and the `LinearMemory` a provider hands
//! it) are named nowhere else in the VM, and nothing forms a reference into guest memory.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// The one call in `crates/vm/src` with the shape of the engine's `Memory::write` that is
/// not one: the loader of a dynamic linker's image, a type of `elf_link/load.rs`.
const NOT_A_MEMORY: (&str, &str) = ("crates/vm/src/elf_link/load.rs", "linker.write(store, memory, base)?;");

/// The files of `crates/vm/src` that take the reservation behind a process memory from its
/// store, and what for.
const TAKES_THE_RESERVATION: [(&str, &str); 2] = [
    ("crates/vm/src/guest_mem.rs", "the permission-checked view of guest memory"),
    ("crates/vm/src/process_vm.rs", "the page below the memory, which native code reads at its safepoints"),
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) != Some("target") {
                collect_rs_files(&path, out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// The code of `src` without its line comments, a method chain that continues on the next
/// line joined to its receiver (`mem\n.read(store, ..)` reads as `mem.read(store, ..)`).
fn code_of(src: &str) -> String {
    src.lines()
        .map(|line| line.split("//").next().unwrap_or("").trim())
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\n.", ".")
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The identifier that ends `text`.
fn last_ident(text: &str) -> &str {
    let start = text.rfind(|c: char| !is_ident(c)).map_or(0, |at| at.saturating_add(1));
    text.get(start..).unwrap_or("")
}

/// The identifier `text` starts with, after what borrows or dereferences it (`&mut *store`).
fn first_ident(text: &str) -> &str {
    let mut rest = text.trim_start();
    loop {
        let stripped = ["&", "*", "mut ", "self."].iter().find_map(|lead| rest.strip_prefix(lead));
        match stripped {
            Some(next) => rest = next.trim_start(),
            None => break,
        }
    }
    let end = rest.find(|c: char| !is_ident(c)).unwrap_or(rest.len());
    rest.get(..end).unwrap_or("")
}

/// Why `line`, a line of code, touches the bytes of a memory through the engine, if it does.
///
/// The engine's handle reads and writes with `Memory::read(store, offset, bytes)` and
/// `write`, and the memory a provider hands it with `read`, `write`, `fill`, `copy_within`
/// and `base`, its address. A call is one of those by what it is called on (a name with
/// `mem` in it), by what it is given first (a store or a caller), or by its path.
fn engine_access(line: &str) -> Option<String> {
    for path in ["Memory::read(", "Memory::write(", "LinearMemory::", "SharedMemory::"] {
        if line.contains(path) {
            return Some(format!("`{path}`"));
        }
    }
    for method in ["read", "write", "fill", "copy_within", "base", "data", "data_mut", "as_ptr", "data_ptr"] {
        let call = format!(".{method}(");
        for (at, _) in line.match_indices(&call) {
            let receiver = last_ident(line.get(..at).unwrap_or(""));
            if receiver.to_ascii_lowercase().contains("mem") {
                return Some(format!("`{receiver}{call}`"));
            }
            let first = first_ident(line.get(at.saturating_add(call.len())..).unwrap_or(""));
            let of_a_store = first.contains("store") || first.contains("caller") || first == "cx";
            if of_a_store && matches!(method, "read" | "write") {
                return Some(format!("`{call}{first}, ..)`"));
            }
        }
    }
    None
}

#[test]
fn the_rule_sees_an_engine_access_however_it_is_written() {
    for line in [
        "mem.read(store, 0, &mut buf)?;",
        "parent_mem.write(&mut store, addr, &bytes)?;",
        "self.memory.read(&self.store, addr, dst)",
        "handle.write(caller, addr, src)",
        "m.read(&*store, 0, &mut [0])",
        "Memory::write(&mem, store, 0, &[1])",
        "let at = memory.base();",
        "proc_memory.fill(0, 0, len)",
        "let p = mem.data_ptr(&store);",
        "LinearMemory::read(&*inner, 0, buf)",
    ] {
        assert!(engine_access(line).is_some(), "`{line}` is an access the rule must see");
    }
    for line in [
        "view.read_into(addr, &mut buf)?;",
        "table.fill(store, first, Val::FuncRef(entry), slots)?;",
        "file.write(&bytes)?;",
        "let data = store.data();",
        "mem.size(store)?",
        "write_guest(store, mem, addr, &bytes)?;",
    ] {
        assert_eq!(engine_access(line), None, "`{line}` touches no memory through the engine");
    }
}

/// M3-04 & M6-02: see the module's documentation.
#[test]
fn guest_memory_is_touched_only_through_the_permission_checked_view() {
    let root = workspace_root();

    // 1. Nothing in the VM, its tests included, reads or writes a memory through the engine,
    //    but the provider's wrapper, which only passes the engine's own accesses on to the
    //    reservation (`architecture_guards_hostmem.rs` has what answers them).
    let mut checked_files = Vec::new();
    for dir in ["crates/vm/src", "crates/vm/tests"] {
        collect_rs_files(&root.join(dir), &mut checked_files);
    }
    checked_files.sort();
    let mut provider_impls = Vec::new();
    let mut takes_the_reservation = Vec::new();
    let mut not_a_memory = 0_usize;
    for file in &checked_files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        if rel.contains("/tests/architecture_guards") {
            continue;
        }
        let code = code_of(&read_text(file));
        assert!(
            !code.contains("SliceGuestMem"),
            "{rel}: `SliceGuestMem` is only for engine-free kernel unit tests, never real guest memory"
        );
        if code.contains("impl LinearMemory for") || code.contains("impl MemoryProvider for") {
            provider_impls.push(rel.clone());
        }
        let in_src = rel.starts_with("crates/vm/src/") && !rel.ends_with("_tests.rs");
        let takes = [".address_space()", ".address_space_of(", ".address_space_arc("];
        if in_src && rel != "crates/vm/src/state.rs" && takes.iter().any(|take| code.contains(take)) {
            takes_the_reservation.push(rel.clone());
        }
        if rel == "crates/vm/src/proc_store.rs" {
            continue;
        }
        // The types a memory is provided through are the store's alone to name in the VM.
        // (Its tests build stores of their own on `hostmem`'s provider, without an OS.)
        assert!(
            !rel.starts_with("crates/vm/src/") || !(code.contains("LinearMemory") || code.contains("MemoryProvider")),
            "{rel} names the engine's memory provider; only `proc_store.rs` gives the engine its memories"
        );
        for (idx, line) in code.lines().enumerate() {
            if (rel.as_str(), line) == NOT_A_MEMORY {
                not_a_memory = not_a_memory.saturating_add(1);
                continue;
            }
            if let Some(access) = engine_access(line) {
                panic!(
                    "{rel}:{}: {access} reads or writes a memory through the engine; guest memory is \
                     reached through `ProcMem` / `GuestView` (M6-02, I6)",
                    idx.saturating_add(1)
                );
            }
        }
    }
    assert_eq!(not_a_memory, 1, "the exemption for {NOT_A_MEMORY:?} no longer matches a line: remove it");
    assert_eq!(
        provider_impls,
        ["crates/vm/src/proc_store.rs"],
        "only the store of a process wraps the memories the engine is provided with"
    );
    let listed: Vec<&str> = TAKES_THE_RESERVATION.iter().map(|(file, _)| *file).collect();
    assert_eq!(
        takes_the_reservation, listed,
        "a file takes the reservation behind a process memory and is not listed with its reason, or a listed \
         file no longer does"
    );

    // 2. The provider's wrapper adds nothing of its own to an access: each is the
    //    reservation's, which asks the permission table, and growing is the kernel's.
    let store_rs = read_text(&root.join("crates/vm/src/proc_store.rs"));
    let (_, wrapper) = store_rs
        .split_once("impl LinearMemory for ProcessMemory {")
        .unwrap_or_else(|| panic!("proc_store.rs must implement `LinearMemory` for `ProcessMemory`"));
    let wrapper = wrapper.split_once("\n}\n").map_or(wrapper, |(wrapper, _)| wrapper);
    for delegate in [
        "self.inner.base()",
        "self.inner.read(offset, bytes)",
        "self.inner.write(offset, bytes)",
        "self.inner.fill(offset, byte, len)",
        "self.inner.copy_within(dst, src, len)",
        "self.may_grow.load(Ordering::Acquire) && self.inner.grow_to(bytes)",
    ] {
        assert!(wrapper.contains(delegate), "`ProcessMemory` must pass an access on unchanged (`{delegate}`)");
    }

    // `guest_mem.rs` never hands out a slice or reference into guest memory, refuses addresses in
    // the null page, and delegates copies and atomics directly to `Reservation`.
    let guest_mem = read_text(&root.join("crates/vm/src/guest_mem.rs"));
    for forbidden_ret in ["-> &[u8]", "-> &mut [u8]", "-> &'a [u8]", "Option<&", "fn bytes("] {
        assert!(
            !guest_mem.contains(forbidden_ret),
            "guest_mem.rs must never return a slice or reference into guest memory (`{forbidden_ret}`)"
        );
    }
    let range_fn = guest_mem
        .find("fn guest_range(")
        .and_then(|at| guest_mem.get(at..))
        .unwrap_or_else(|| panic!("guest_range is missing from guest_mem.rs"));
    assert!(range_fn.contains("addr < PAGE_SIZE"), "the kernel must refuse addresses in the null page");
    for (method, delegate) in [
        ("fn read_into(", ".read_into(offset, dst)"),
        ("fn write_bytes(", ".write_from(offset, src)"),
        ("pub(crate) fn fetch_into(", ".fetch_into(offset, dst)"),
        ("pub(crate) fn is_zero(", ".is_zero(offset, len)"),
        ("fn atomic_load_u32(", ".atomic_load_u32(offset)"),
        ("fn atomic_cmpxchg_u32(", ".atomic_cmpxchg_u32(offset, expected, desired)"),
        ("pub(crate) fn atomic_cmpxchg_u64(", ".atomic_cmpxchg_u64(offset, expected, desired)"),
    ] {
        let body = guest_mem
            .find(method)
            .and_then(|at| guest_mem.get(at..))
            .and_then(|rest| rest.split_once("\n    }\n").map(|(body, _)| body))
            .unwrap_or_else(|| panic!("`{method}` is missing from guest_mem.rs"));
        assert!(
            body.contains(delegate),
            "`{method}` in guest_mem.rs must delegate to `Reservation` (`{delegate}`)"
        );
    }

    // `GuestBus::compare_exchange` uses real 32- and 64-bit atomic compare-exchange on `ProcMem`.
    let bus_rs = read_text(&root.join("crates/vm/src/dyncall/bus.rs"));
    assert!(
        bus_rs.contains(".atomic_cmpxchg_u32(") && bus_rs.contains(".atomic_cmpxchg_u64("),
        "dyncall GuestBus::compare_exchange must use ProcMem's real atomic compare-exchange (M6-02)"
    );

    // The kernel crate reaches pages only through the two `GuestMem` operations, and the
    // syscalls that change the address space all mirror the change.
    let mem_rs = read_text(&root.join("crates/kernel/src/mem.rs"));
    assert!(mem_rs.contains("fn protect_pages(") && mem_rs.contains("fn discard_pages("));
    let mm = [
        read_text(&root.join("crates/kernel/src/syscall/mm.rs")),
        read_text(&root.join("crates/kernel/src/syscall/mm_ops.rs")),
    ]
    .concat();
    assert!(!mm.contains("zero_range("), "an unmapped page holds nothing: mappings are never zeroed by hand");
    // `sys_mmap` is `mmap_pages` for a caller that asks for whole pages.
    assert!(mm.contains("    mmap_pages(ctx, addr, len, prot, flags, fd, offset, None)\n}"));
    for handler in ["pub fn sys_brk(", "pub fn sys_munmap(", "pub(super) fn mmap_pages(", "pub fn sys_mprotect(", "pub fn sys_madvise(", "pub fn sys_mremap("] {
        let body = mm
            .find(handler)
            .and_then(|at| mm.get(at..))
            .and_then(|rest| rest.split_once("\n}\n").map(|(body, _)| body))
            .unwrap_or_else(|| panic!("`{handler}` is missing"));
        assert!(
            ["mirror(ctx", "back_new_mapping(", "finish_munmap(ctx"].iter().any(|m| body.contains(m)),
            "`{handler}` must carry its change into page protection"
        );
    }
    // The layer that gives a process 4 KiB pages (`docs/arch.md` §6.6) changes the address
    // space only by calling those handlers.
    let small = read_text(&root.join("crates/kernel/src/syscall/small_pages.rs"));
    assert!(!small.contains("plan_mmap(") && !small.contains("commit_m") && !small.contains(".munmap("));
    for handler in ["sys_mmap", "sys_munmap", "sys_mprotect", "sys_madvise", "sys_mremap", "sys_msync"] {
        let body = small
            .find(&format!("pub fn {handler}("))
            .and_then(|at| small.get(at..))
            .and_then(|rest| rest.split_once("\n}\n").map(|(body, _)| body))
            .unwrap_or_else(|| panic!("`{handler}` is missing from small_pages.rs"));
        assert!(body.contains(&format!("mm::{handler}(ctx")), "`{handler}` must pass a plain process through");
    }
}
