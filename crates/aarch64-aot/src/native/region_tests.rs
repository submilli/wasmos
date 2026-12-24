//! Functional tests of native arm64 own-code regions on the reference executor
//! (`wasmos_aarch64::step`), running on every host architecture without Wasmtime.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::HashMap;

use wasmos_aarch64::decode::SP;
use wasmos_aarch64::encode::asm;
use wasmos_aarch64::{step, Bus, BusFault, Cpu};

use super::buffer::Blob;
use super::{build_region, Host, RegionVm};
use crate::region::{discover_with, POLL};

const HOST: Host = Host { address_bits: 38, lse: true };
const CODE: u64 = 0x10_0000;
const GUEST_BASE: u64 = 0x0200_0000;
const RETURN: u64 = 0x7777_0000;
const TAIL_LAND: u64 = 0x8888_0000;
const NEXT_VMCTX: u64 = 0x2900_0000;
const VMCTX: u64 = 0x2000_0000;
const MEM_DEF: u64 = 0x2100_0000;
const TABLE_DEF: u64 = 0x2110_0000;
const TABLE_BASE: u64 = 0x2120_0000;
const FUNCREF: u64 = 0x2140_0000;
const STORE: u64 = 0x2200_0000;
const EPOCH: u64 = 0x2300_0000;
const HART: u64 = 0x2400_0000;
const LIMIT: u64 = 0x3000_0000;
const STACK: u64 = 0x3010_0000;
const MEMORY: u64 = 0x40_0000_0000;
const HOST_FPCR: u64 = 0x0040_0000;

fn vm() -> RegionVm {
    RegionVm {
        table: 0x60,
        table_base: 0,
        table_slots: 1 << 16,
        memory: 0x40,
        memory_base: 8,
        store: 0x48,
        epoch: 0x50,
        deadline: 0x10,
        stack_limit: 0x18,
        func_ref_code: 8,
        func_ref_vmctx: 24,
    }
}

#[derive(Default)]
struct Mem(HashMap<u64, u8>);

impl Mem {
    fn put(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            self.0.insert(addr + i as u64, b);
        }
    }
    fn write64(&mut self, addr: u64, val: u64) {
        self.put(addr, &val.to_le_bytes());
    }
    fn write32(&mut self, addr: u64, val: u32) {
        self.put(addr, &val.to_le_bytes());
    }
    fn read64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|i| self.0.get(&(addr + i as u64)).copied().unwrap_or(0)))
    }
    fn read128(&self, addr: u64) -> u128 {
        u128::from_le_bytes(std::array::from_fn(|i| self.0.get(&(addr + i as u64)).copied().unwrap_or(0)))
    }
}

impl Bus for Mem {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.load(addr, buf)
    }
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.0.get(&(addr + i as u64)).copied().unwrap_or(0);
        }
        Ok(())
    }
    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.put(addr, bytes);
        Ok(())
    }
    fn compare_exchange(&mut self, _: u64, _: &mut [u8], _: &[u8]) -> Result<bool, BusFault> {
        Ok(false)
    }
    fn time(&mut self) -> u64 {
        0
    }
}

fn setup(blob: &Blob, epoch: u64, deadline: u64, tail_target: Option<u64>) -> (Cpu, Mem) {
    let layout = vm();
    let mut mem = Mem::default();
    for (i, &w) in blob.words.iter().enumerate() {
        mem.write32(CODE + 4 * i as u64, w);
    }
    mem.write64(VMCTX + u64::from(layout.memory), MEM_DEF);
    mem.write64(MEM_DEF + u64::from(layout.memory_base), MEMORY);
    mem.write64(VMCTX + u64::from(layout.table), TABLE_DEF);
    mem.write64(TABLE_DEF + u64::from(layout.table_base), TABLE_BASE);
    mem.write64(VMCTX + u64::from(layout.store), STORE);
    mem.write64(VMCTX + u64::from(layout.epoch), EPOCH);
    mem.write64(EPOCH, epoch);
    mem.write64(STORE + u64::from(layout.deadline), deadline);
    mem.write64(STORE + u64::from(layout.stack_limit), LIMIT);
    if let Some(target) = tail_target {
        let slot = crate::region::slot(target, layout.table_slots);
        // Wasmtime funcref table entries carry tag bit 0 set.
        mem.write64(TABLE_BASE + 8 * u64::from(slot), FUNCREF | 1);
        mem.write64(FUNCREF + u64::from(layout.func_ref_code), TAIL_LAND);
        mem.write64(FUNCREF + u64::from(layout.func_ref_vmctx), NEXT_VMCTX);
    }
    let mut cpu = Cpu::new(0);
    cpu.set_pc(CODE);
    cpu.set_x(2, VMCTX);
    cpu.set_x(3, VMCTX);
    cpu.set_x(4, HART);
    cpu.set_x(SP, STACK);
    cpu.set_x(29, 0x2929_2929_2929_2929);
    cpu.set_x(30, RETURN);
    cpu.set_fpcr(HOST_FPCR);
    for r in 19..=28_u8 {
        cpu.set_x(r, 0xaaaa_0000 + u64::from(r));
    }
    for d in 8..=15_u8 {
        cpu.vregs_mut().set(d, u128::from(0xbbbb_0000 + u64::from(d)));
    }
    (cpu, mem)
}

fn run_until_exit(cpu: &mut Cpu, mem: &mut Mem) -> u64 {
    for _ in 0..50_000 {
        let pc = cpu.pc();
        if pc == RETURN || pc == TAIL_LAND {
            return pc;
        }
        let word = u32::from_le_bytes(std::array::from_fn(|i| mem.0.get(&(pc + i as u64)).copied().unwrap_or(0)));
        step(cpu, mem, word).unwrap_or_else(|e| panic!("fault at {pc:#x} ({word:#010x}): {e:?}"));
    }
    panic!("did not finish")
}

fn assert_abi_preserved(cpu: &Cpu) {
    assert_eq!(cpu.x(SP), STACK, "host sp");
    assert_eq!(cpu.x(29), 0x2929_2929_2929_2929, "host x29");
    assert_eq!(cpu.x(30), RETURN, "host x30");
    assert_eq!(cpu.fpcr(), HOST_FPCR, "host FPCR");
    for r in 19..=28_u8 {
        assert_eq!(cpu.x(r), 0xaaaa_0000 + u64::from(r), "callee-saved x{r}");
    }
    for d in 8..=15_u8 {
        assert_eq!(cpu.vregs().get(d) as u64, 0xbbbb_0000 + u64::from(d), "callee-saved d{d}");
    }
}

fn compile(words: &[u32]) -> Blob {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let region = discover_with(GUEST_BASE, 256, true, &mut |addr, buf| {
        let Some(off) = addr.checked_sub(GUEST_BASE).and_then(|o| usize::try_from(o).ok()) else { return false };
        match bytes.get(off..off + buf.len()) {
            Some(src) => {
                buf.copy_from_slice(src);
                true
            }
            None => false,
        }
    })
    .unwrap_or_else(|| panic!("discover_with failed"));
    build_region(&region, Cpu::LAYOUT, vm(), HOST).unwrap_or_else(|e| panic!("build_region failed: {e:?}"))
}

#[test]
fn region_executes_simd_loop_preserves_abi_and_tail_calls_next_region() {
    // `fadd v8.4s, v8.4s, v1.4s; subs x0, x0, #1; b.ne -8; ret`
    let blob = compile(&[0x4e21_d508, 0xf100_0400, 0x54ff_ffc1, asm::RET]);
    let ret_target = GUEST_BASE + 0x4000;
    let (mut cpu, mut mem) = setup(&blob, 0, 100, Some(ret_target));
    cpu.set_x(5, GUEST_BASE);

    let h = Cpu::LAYOUT;
    mem.write64(HART + h.x as u64, 5); // x0 = 5 iterations
    mem.write64(HART + h.x as u64 + 30 * 8, ret_target); // x30 = ret_target
    let ones = u128::from_le_bytes([1.0_f32.to_le_bytes(); 4].concat().try_into().unwrap_or([0; 16]));
    mem.put(HART + h.v as u64 + 8 * 16, &ones.to_le_bytes()); // v8 = [1, 1, 1, 1]
    mem.put(HART + h.v as u64 + 16, &ones.to_le_bytes()); // v1 = [1, 1, 1, 1]

    let landed = run_until_exit(&mut cpu, &mut mem);
    assert_eq!(landed, TAIL_LAND, "should tail-call through regions table");
    assert_abi_preserved(&cpu);
    assert_eq!(cpu.x(2), NEXT_VMCTX);
    assert_eq!(cpu.x(3), VMCTX);
    assert_eq!(cpu.x(4), HART);
    assert_eq!(cpu.x(5), ret_target);
    assert_eq!(mem.read64(HART + h.x as u64), 0);
    assert_eq!(mem.read64(HART + h.instret as u64), 5 * 3 + 1);
    let sixes = u128::from_le_bytes([6.0_f32.to_le_bytes(); 4].concat().try_into().unwrap_or([0; 16]));
    assert_eq!(mem.read128(HART + h.v as u64 + 8 * 16), sixes);
}

#[test]
fn region_entry_miss_and_entry_poll_return_cleanly() {
    let blob = compile(&[0x9100_0400, asm::RET]);
    let h = Cpu::LAYOUT;

    // 1. Entry mismatch returns pc in x2 untouched with zero instret.
    let (mut cpu, mut mem) = setup(&blob, 0, 100, None);
    cpu.set_x(5, GUEST_BASE + 0x100);
    assert_eq!(run_until_exit(&mut cpu, &mut mem), RETURN);
    assert_abi_preserved(&cpu);
    assert_eq!(cpu.x(2), GUEST_BASE + 0x100);
    assert_eq!(mem.read64(HART + h.instret as u64), 0);

    // 2. Entry epoch expired stores pc into hart.pc and returns POLL.
    let (mut cpu, mut mem) = setup(&blob, 100, 100, None);
    cpu.set_x(5, GUEST_BASE);
    assert_eq!(run_until_exit(&mut cpu, &mut mem), RETURN);
    assert_abi_preserved(&cpu);
    assert_eq!(cpu.x(2), POLL);
    assert_eq!(mem.read64(HART + h.pc as u64), GUEST_BASE);
}
