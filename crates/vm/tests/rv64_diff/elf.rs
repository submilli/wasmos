//! ELF64 builders wrapping a [`Batch`] of generated RV64GCV programs for:
//! 1. Linux user-mode (`user_elf` at `0x1_0000`): run by `wasmos-rv64` (`run` and `run_cached`)
//!    and translated ahead of time by `wasmos-rv64-aot` in a WasmOS `Os`.
//! 2. Bare-metal HTIF (`htif_elf` at `0x8000_0000`): run by Sail (`sail_riscv_sim`) and Spike
//!    (`riscv-isa-sim`), exporting `tohost`, `fromhost`, `begin_signature`, and `end_signature`.

use super::asm::{add, addi, auipc, csr, j_type, lui, sd, sub, CodeBuf, ECALL, RA, SP};
use super::gen::Batch;
use super::state::{SIG_BYTES, WORK_AREA_BYTES};

pub const USER_TEXT: u64 = 0x0001_0000;
pub const USER_DATA: u64 = 0x0010_0000;

pub const HTIF_TEXT: u64 = 0x8000_0000;
pub const HTIF_DATA: u64 = 0x8010_0000;

const STACK_SIZE: u64 = 0x0001_0000; // 64 KiB

pub struct BuiltImage {
    pub elf: Vec<u8>,
    pub text_addr: u64,
    pub text_bytes: Vec<u8>,
    pub data_addr: u64,
    pub data_bytes: Vec<u8>,
    pub mem_end: u64,
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

/// Emits `auipc rd, hi20; addi rd, rd, lo12` at `code` (loaded at `text_base`) to materialize `target`.
fn emit_pc_rel(code: &mut CodeBuf, text_base: u64, rd: u8, target: u64) {
    let pc = text_base + code.len() as u64;
    let delta = (target as i64) - (pc as i64);
    let hi = (delta + 0x800) >> 12;
    let lo = delta - (hi << 12);
    code.emit32(auipc(rd, (hi as u32) & 0xf_ffff));
    code.emit32(addi(rd, rd, lo as i32));
}

struct Sym {
    name: String,
    addr: u64,
    size: u64,
    info: u8, // (bind << 4) | type
    shndx: u16,
}

/// Builds the Linux user-mode `ET_EXEC` ELF for `batch` (optionally with `.symtab` function symbols).
pub fn user_elf(batch: &Batch, with_symbols: bool) -> BuiltImage {
    let n = batch.programs.len() as u64;
    let work_total = n * WORK_AREA_BYTES as u64;
    let sig_base = align_up(USER_DATA + work_total, 64);
    let sig_total = n * SIG_BYTES as u64;
    let stack_base = align_up(sig_base + sig_total, 0x1000);
    let stack_top = stack_base + STACK_SIZE;

    let mut code = CodeBuf::default();
    emit_pc_rel(&mut code, USER_TEXT, SP, stack_top);
    let mut call_patches = Vec::with_capacity(batch.programs.len());
    for i in 0..batch.programs.len() {
        let work_addr = USER_DATA + (i * WORK_AREA_BYTES) as u64;
        let sig_addr = sig_base + (i * SIG_BYTES) as u64;
        emit_pc_rel(&mut code, USER_TEXT, 10, work_addr); // a0
        emit_pc_rel(&mut code, USER_TEXT, 11, sig_addr); // a1
        call_patches.push(code.emit32(0));
    }

    // Write `sig_base[..sig_total]` to stdout (`fd = 1`, `SYS_write = 64`), then `SYS_exit(0)` (`93`).
    emit_pc_rel(&mut code, USER_TEXT, 8, sig_base); // s0 = ptr
    emit_pc_rel(&mut code, USER_TEXT, 9, sig_base + sig_total); // s1 = end
    code.emit32(sub(9, 9, 8)); // s1 = remaining len
    let write_loop = code.len();
    code.emit32(addi(10, 0, 1)); // a0 = stdout
    code.emit32(addi(11, 8, 0)); // a1 = ptr
    code.emit32(addi(12, 9, 0)); // a2 = len
    code.emit32(addi(17, 0, 64)); // a7 = SYS_write
    code.emit32(ECALL);
    let bad_write = code.emit32(0);
    code.emit32(add(8, 8, 10));
    code.emit32(sub(9, 9, 10));
    let more = code.emit32(0);
    code.patch_b(more, 1, 9, 0, write_loop); // bne s1, x0, write_loop
    code.emit32(addi(10, 0, 0));
    let to_exit = code.emit32(0);
    let fail_lbl = code.len();
    code.emit32(addi(10, 0, 1));
    let exit_lbl = code.len();
    code.patch_b(bad_write, 5, 0, 10, fail_lbl); // bge x0, a0, fail_lbl (a0 <= 0)
    code.patch_j(to_exit, 0, exit_lbl);
    code.emit32(addi(17, 0, 93)); // a7 = SYS_exit
    code.emit32(ECALL);
    code.align4();

    let mut syms = vec![Sym {
        name: "_start".into(),
        addr: USER_TEXT,
        size: code.len() as u64,
        info: 0x12, // STB_GLOBAL | STT_FUNC
        shndx: 1,
    }];
    append_programs(&mut code, USER_TEXT, batch, &call_patches, &mut syms);

    let mut data_bytes = Vec::with_capacity(work_total as usize);
    for prog in &batch.programs {
        data_bytes.extend_from_slice(&prog.work_area);
    }
    let text_bytes = code.into_bytes();
    let elf = pack_elf(
        USER_TEXT,
        &text_bytes,
        USER_DATA,
        &data_bytes,
        stack_top,
        if with_symbols { &syms } else { &[] },
    );
    BuiltImage {
        elf,
        text_addr: USER_TEXT,
        text_bytes,
        data_addr: USER_DATA,
        data_bytes,
        mem_end: stack_top,
    }
}

/// Builds the bare-metal M-mode HTIF `ET_EXEC` ELF for Sail and Spike.
pub fn htif_elf(batch: &Batch) -> Vec<u8> {
    let n = batch.programs.len() as u64;
    let work_total = n * WORK_AREA_BYTES as u64;
    let tohost_off = align_up(work_total, 64);
    let tohost_addr = HTIF_DATA + tohost_off;
    let fromhost_addr = tohost_addr + 8;
    let sig_base = align_up(fromhost_addr + 8, 64);
    let sig_total = n * SIG_BYTES as u64;
    let sig_end = sig_base + sig_total;
    let stack_base = align_up(sig_end, 0x1000);
    let stack_top = stack_base + STACK_SIZE;

    let mut code = CodeBuf::default();
    // Enable `mstatus.FS` (`1 << 13`) and `mstatus.VS` (`1 << 9`) in M-mode (`mstatus` = `0x300`).
    code.emit32(lui(5, 2)); // t0 = 0x2000 (FS = Initial)
    code.emit32(addi(5, 5, 0x200)); // t0 = 0x2200 (FS = Initial, VS = Initial)
    code.emit32(csr(2, 0x300, 5, 0)); // csrrs x0, mstatus, t0

    emit_pc_rel(&mut code, HTIF_TEXT, SP, stack_top);
    let mut call_patches = Vec::with_capacity(batch.programs.len());
    for i in 0..batch.programs.len() {
        let work_addr = HTIF_DATA + (i * WORK_AREA_BYTES) as u64;
        let sig_addr = sig_base + (i * SIG_BYTES) as u64;
        emit_pc_rel(&mut code, HTIF_TEXT, 10, work_addr);
        emit_pc_rel(&mut code, HTIF_TEXT, 11, sig_addr);
        call_patches.push(code.emit32(0));
    }

    // Signal exit 0 to HTIF: `*tohost = 1`, then spin (`j .`).
    emit_pc_rel(&mut code, HTIF_TEXT, 5, tohost_addr);
    code.emit32(addi(6, 0, 1));
    code.emit32(sd(6, 5, 0));
    code.emit32(j_type(0, 0)); // j .
    code.align4();

    let mut syms = vec![
        Sym { name: "_start".into(), addr: HTIF_TEXT, size: code.len() as u64, info: 0x12, shndx: 1 },
        Sym { name: "tohost".into(), addr: tohost_addr, size: 8, info: 0x11, shndx: 2 },
        Sym { name: "fromhost".into(), addr: fromhost_addr, size: 8, info: 0x11, shndx: 2 },
        Sym { name: "begin_signature".into(), addr: sig_base, size: 0, info: 0x10, shndx: 3 },
        Sym { name: "end_signature".into(), addr: sig_end, size: 0, info: 0x10, shndx: 3 },
    ];
    append_programs(&mut code, HTIF_TEXT, batch, &call_patches, &mut syms);

    let mut data_bytes = Vec::with_capacity((tohost_off + 16) as usize);
    for prog in &batch.programs {
        data_bytes.extend_from_slice(&prog.work_area);
    }
    data_bytes.resize((tohost_off + 16) as usize, 0);
    let text_bytes = code.into_bytes();
    pack_elf(HTIF_TEXT, &text_bytes, HTIF_DATA, &data_bytes, stack_top, &syms)
}

fn append_programs(
    code: &mut CodeBuf,
    text_base: u64,
    batch: &Batch,
    call_patches: &[usize],
    syms: &mut Vec<Sym>,
) {
    for (i, prog) in batch.programs.iter().enumerate() {
        let base_off = code.len();
        for &chunk in prog.code.as_chunks::<2>().0 {
            code.emit16(u16::from_le_bytes(chunk));
        }
        code.patch_j(call_patches[i], RA, base_off);
        for (fn_idx, &fn_off) in prog.func_offsets.iter().enumerate() {
            let next_off = prog
                .func_offsets
                .get(fn_idx + 1)
                .copied()
                .unwrap_or(prog.code.len());
            syms.push(Sym {
                name: format!("prog_{i}_fn_{fn_idx}"),
                addr: text_base + (base_off + fn_off) as u64,
                size: (next_off - fn_off) as u64,
                info: 0x12,
                shndx: 1,
            });
        }
    }
}

/// Serializes an ELF64 little-endian RISC-V `ET_EXEC` image with two `PT_LOAD` segments and
/// optional `.text`, `.data`, `.symtab`, `.strtab`, and `.shstrtab` sections.
fn pack_elf(
    text_vaddr: u64,
    text: &[u8],
    data_vaddr: u64,
    data: &[u8],
    mem_end: u64,
    syms: &[Sym],
) -> Vec<u8> {
    let text_off = 0x1000_u64;
    let data_off = align_up(text_off + text.len() as u64, 0x1000);
    let after_data = align_up(data_off + data.len() as u64, 8);

    let mut out = Vec::new();
    // ELF64 header (phoff = 64, 2 program headers; shoff patched below if `syms` non-empty).
    out.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend([0_u8; 8]);
    out.extend(2_u16.to_le_bytes()); // ET_EXEC
    out.extend(243_u16.to_le_bytes()); // EM_RISCV
    out.extend(1_u32.to_le_bytes());
    out.extend(text_vaddr.to_le_bytes()); // e_entry
    out.extend(64_u64.to_le_bytes()); // e_phoff
    let shoff_pos = out.len();
    out.extend(0_u64.to_le_bytes()); // e_shoff (patched if syms non-empty)
    out.extend(0x0004_u32.to_le_bytes()); // EF_RISCV_FLOAT_ABI_DOUBLE | RVC
    let shnum: u16 = if syms.is_empty() { 0 } else { 7 };
    let shstrndx: u16 = if syms.is_empty() { 0 } else { 6 };
    for half in [64_u16, 56, 2, 64, shnum, shstrndx] {
        out.extend(half.to_le_bytes());
    }

    // Program headers: PF_R | PF_X (5) for text, PF_R | PF_W (6) for data + bss.
    for (flags, off, vaddr, filesz, memsz) in [
        (5_u32, text_off, text_vaddr, text.len() as u64, text.len() as u64),
        (6_u32, data_off, data_vaddr, data.len() as u64, mem_end - data_vaddr),
    ] {
        out.extend(1_u32.to_le_bytes()); // PT_LOAD
        out.extend(flags.to_le_bytes());
        for w in [off, vaddr, vaddr, filesz, memsz, 0x1000] {
            out.extend(w.to_le_bytes());
        }
    }

    out.resize(text_off as usize, 0);
    out.extend_from_slice(text);
    out.resize(data_off as usize, 0);
    out.extend_from_slice(data);
    if syms.is_empty() {
        return out;
    }

    out.resize(after_data as usize, 0);
    let mut strtab = vec![0_u8];
    let mut symtab = vec![0_u8; 24]; // STN_UNDEF
    for sym in syms {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(sym.name.as_bytes());
        strtab.push(0);
        symtab.extend(name_off.to_le_bytes());
        symtab.push(sym.info);
        symtab.push(0); // st_other
        symtab.extend(sym.shndx.to_le_bytes());
        symtab.extend(sym.addr.to_le_bytes());
        symtab.extend(sym.size.to_le_bytes());
    }
    let shstrtab = b"\0.text\0.data\0.bss\0.symtab\0.strtab\0.shstrtab\0";

    let symtab_off = out.len() as u64;
    out.extend_from_slice(&symtab);
    let strtab_off = out.len() as u64;
    out.extend_from_slice(&strtab);
    let shstrtab_off = out.len() as u64;
    out.extend_from_slice(shstrtab);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    let shoff = out.len() as u64;
    out[shoff_pos..shoff_pos + 8].copy_from_slice(&shoff.to_le_bytes());

    // Section headers: 0=NULL, 1=.text, 2=.data, 3=.bss, 4=.symtab, 5=.strtab, 6=.shstrtab
    let push_shdr = |buf: &mut Vec<u8>,
                     name: u32,
                     ty: u32,
                     flags: u64,
                     addr: u64,
                     off: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     align: u64,
                     entsize: u64| {
        buf.extend(name.to_le_bytes());
        buf.extend(ty.to_le_bytes());
        buf.extend(flags.to_le_bytes());
        buf.extend(addr.to_le_bytes());
        buf.extend(off.to_le_bytes());
        buf.extend(size.to_le_bytes());
        buf.extend(link.to_le_bytes());
        buf.extend(info.to_le_bytes());
        buf.extend(align.to_le_bytes());
        buf.extend(entsize.to_le_bytes());
    };
    let bss_vaddr = data_vaddr + data.len() as u64;
    let bss_off = data_off + data.len() as u64;
    let bss_size = (mem_end - data_vaddr) - data.len() as u64;
    push_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(&mut out, 1, 1, 6, text_vaddr, text_off, text.len() as u64, 0, 0, 4, 0);
    push_shdr(&mut out, 7, 1, 3, data_vaddr, data_off, data.len() as u64, 0, 0, 8, 0);
    push_shdr(&mut out, 13, 8, 3, bss_vaddr, bss_off, bss_size, 0, 0, 8, 0);
    push_shdr(&mut out, 18, 2, 0, 0, symtab_off, symtab.len() as u64, 5, 1, 8, 24);
    push_shdr(&mut out, 26, 3, 0, 0, strtab_off, strtab.len() as u64, 0, 0, 1, 0);
    push_shdr(&mut out, 34, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 1, 0);
    out
}
