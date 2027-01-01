//! System calls, breakpoints, system registers and the instructions that do nothing here.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{at, movz, Machine, BRK, NOP};
use wasmos_aarch64::decode::sysreg::{COUNTER_HZ, CTR_VALUE, DCZID_VALUE, FPCR_MASK, FPSR_MASK, MIDR_VALUE};
use wasmos_aarch64::{Event, Fault};

#[test]
fn svc_returns_past_itself_and_counts() {
    // mov x8, #93; svc #0; mov x0, #5; brk
    let mut m = Machine::new(&[movz(8, 93), 0xd400_0001, movz(0, 5), BRK]);
    assert_eq!(m.go(), Event::Svc);
    assert_eq!((m.cpu.pc(), m.x(8), m.x(0), m.cpu.instret()), (at(2), 93, 0, 2));
    // The caller puts the result in x0; the code goes on after the call.
    m.set_x(0, 77);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.x(0), m.cpu.instret()), (5, 3));

    // The immediate of an svc means nothing: svc #0x1234
    let mut m = Machine::new(&[0xd402_4681]);
    assert_eq!(m.go(), Event::Svc);
    assert_eq!(m.cpu.pc(), at(1));
}

#[test]
fn brk_stops_at_itself() {
    // mov x0, #1; brk #1; mov x0, #2
    let mut m = Machine::new(&[movz(0, 1), 0xd420_0020, movz(0, 2)]);
    assert_eq!(m.go(), Event::Brk);
    assert_eq!((m.cpu.pc(), m.x(0), m.cpu.instret()), (at(1), 1, 1));
    assert_eq!(m.go(), Event::Brk);
    assert_eq!(m.cpu.instret(), 1);
}

#[test]
fn an_instruction_that_is_not_one_is_a_fault_that_changes_nothing() {
    // udf #0, a word of an unallocated group, mrs x0, sctlr_el1, msr ctr_el0, x0
    for word in [0x0000_0000, 0x0200_0000, 0xd538_1000, 0xd51b_0020] {
        let mut m = Machine::new(&[movz(0, 3), word]);
        assert_eq!(m.go(), Event::Fault(Fault::Illegal), "{word:#010x}");
        assert_eq!((m.cpu.pc(), m.x(0), m.cpu.instret()), (at(1), 3, 1));
        // It is still there when the executor is asked again.
        assert_eq!(m.go(), Event::Fault(Fault::Illegal));
        assert_eq!(m.cpu.pc(), at(1));
    }
}

#[test]
fn nzcv_reads_and_writes_the_flags_in_bits_31_to_28() {
    // mrs x0, nzcv; msr nzcv, x1; mrs x2, nzcv
    let mut m = Machine::new(&[0xd53b_4200, 0xd51b_4201, 0xd53b_4202]);
    m.cpu.set_flags(0b1010);
    m.set_x(1, 0xffff_ffff_6fff_ffff);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!(m.x(0), 0xa000_0000);
    assert_eq!(m.cpu.flags(), 0b0110);
    assert_eq!(m.x(2), 0x6000_0000);

    // mrs xzr, nzcv reads into nothing; msr nzcv, xzr clears the flags.
    let mut m = Machine::new(&[0xd53b_421f, 0xd51b_421f]);
    m.cpu.set_flags(0b1111);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.flags(), 0b1111);
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.flags(), 0);
}

#[test]
fn the_floating_point_registers_keep_the_bits_they_have() {
    // msr fpcr, x1; mrs x3, fpcr; msr fpsr, x2; mrs x4, fpsr
    let mut m = Machine::new(&[0xd51b_4401, 0xd53b_4403, 0xd51b_4422, 0xd53b_4424]);
    m.set_x(1, u64::MAX);
    m.set_x(2, u64::MAX);
    assert_eq!(m.run(4), Event::Budget);
    assert_eq!((m.x(3), m.x(4)), (FPCR_MASK, FPSR_MASK));
    assert_eq!((m.cpu.fpcr(), m.cpu.fpsr()), (FPCR_MASK, FPSR_MASK));

    // A rounding mode is stored and read back: RMode = 0b11.
    let mut m = Machine::new(&[0xd51b_4401, 0xd53b_4403]);
    m.set_x(1, 0x00c0_0000);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!(m.x(3), 0x00c0_0000);

    // Arithmetic leaves the status register alone: fmov d0, #1.0; fdiv d1, d0, d2 by zero.
    let mut m = Machine::new(&[0x1e6e_1000, 0x1e62_1801, 0xd53b_4424]);
    assert_eq!(m.run(3), Event::Budget);
    assert_eq!(m.cpu.vregs().get(1), u128::from(f64::INFINITY.to_bits()));
    assert_eq!(m.x(4), 0);
}

#[test]
fn the_thread_pointer_is_64_bits_of_state() {
    // msr tpidr_el0, x3; mrs x5, tpidr_el0
    let mut m = Machine::new(&[0xd51b_d043, 0xd53b_d045]);
    m.set_x(3, 0xfedc_ba98_7654_3210);
    assert_eq!(m.run(2), Event::Budget);
    assert_eq!(m.x(5), 0xfedc_ba98_7654_3210);
    assert_eq!(m.cpu.tpidr(), 0xfedc_ba98_7654_3210);

    m.cpu.set_tpidr(42);
    m.cpu.set_pc(at(1));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.x(5), 42);
}

#[test]
fn the_constant_registers_describe_this_processor() {
    // mrs x4, ctr_el0; mrs x5, dczid_el0; mrs x6, cntfrq_el0; mrs x9, midr_el1;
    // mrs x10, id_aa64isar0_el1; mrs x11, id_aa64pfr0_el1; mrs x12, tpidrro_el0;
    // mrs x13, id_aa64mmfr0_el1
    let program =
        [0xd53b_0024, 0xd53b_00e5, 0xd53b_e006, 0xd538_0009, 0xd538_060a, 0xd538_040b, 0xd53b_d06c, 0xd538_070d];
    let mut m = Machine::new(&program);
    for reg in 4..14 {
        m.set_x(reg, 0xdead);
    }
    assert_eq!(m.run(program.len() as u64), Event::Budget);
    assert_eq!((m.x(4), CTR_VALUE), (0x8444_c004, 0x8444_c004));
    // A block of `dc zva` is 64 bytes, which is what the instruction zeroes.
    assert_eq!((m.x(5), DCZID_VALUE), (4, 4));
    assert_eq!((m.x(6), COUNTER_HZ), (1_000_000_000, 1_000_000_000));
    assert_eq!(m.x(9), MIDR_VALUE);
    // CRC32 and the LSE atomics, which the decoder has.
    assert_eq!(m.x(10), 0x0021_0000);
    assert_eq!(m.x(11), 0x11);
    assert_eq!((m.x(12), m.x(13)), (0, 0));
}

#[test]
fn the_counters_read_the_clock_of_the_bus() {
    // mrs x7, cntvct_el0; mrs x8, cntpct_el0
    let mut m = Machine::new(&[0xd53b_e047, 0xd53b_e028]);
    m.ram.now = 123_456_789_012;
    assert_eq!(m.run(1), Event::Budget);
    m.ram.now = 123_456_789_999;
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!((m.x(7), m.x(8)), (123_456_789_012, 123_456_789_999));
}

#[test]
fn hints_barriers_and_pointer_authentication_change_nothing() {
    // nop; paciasp; autiasp; pacia x0, x1; ic ivau, x0; clrex; isb; bti c;
    // prfm pldl1keep, [x1]; prfm pldl1keep, .+8
    let program =
        [NOP, 0xd503_233f, 0xd503_23bf, 0xdac1_0020, 0xd50b_7520, 0xd503_3f5f, 0xd503_3fdf, 0xd503_245f, 0xf980_0020, 0xd800_0040];
    let mut m = Machine::new(&program);
    m.set_x(0, 0x1111);
    // A prefetch reads nothing: its address need not be memory.
    m.set_x(1, 0x2222);
    m.set_x(30, 0x3333);
    m.cpu.set_flags(0b0101);
    let before = m.cpu.clone();
    assert_eq!(m.run(program.len() as u64), Event::Budget);
    assert_eq!(m.cpu.pc(), at(program.len() as u64));
    assert_eq!(m.cpu.instret(), program.len() as u64);
    for reg in 0..31 {
        assert_eq!(m.x(reg), before.x(reg), "x{reg}");
    }
    assert_eq!((m.sp(), m.cpu.flags()), (before.x(common::SP), 0b0101));
    assert_eq!(m.cpu.vregs(), before.vregs());
}

#[test]
fn authenticated_returns_and_branches_are_the_plain_ones() {
    // retaa
    let mut m = Machine::new(&[0xd65f_0bff]);
    m.set_x(30, at(6));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.pc(), at(6));
    // braaz x1
    let mut m = Machine::new(&[0xd61f_083f]);
    m.set_x(1, at(2));
    assert_eq!(m.run(1), Event::Budget);
    assert_eq!(m.cpu.pc(), at(2));
}

#[test]
fn barriers_and_ordered_accesses_go_through_the_bus() {
    use wasmos_aarch64::{run, Bus, BusFault, Cpu};

    #[derive(Default)]
    struct TraceBus {
        code: Vec<u8>,
        word: [u8; 8],
        fences: usize,
        acquires: usize,
        releases: usize,
    }

    impl Bus for TraceBus {
        fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
            let off = usize::try_from(addr).unwrap();
            buf.copy_from_slice(&self.code[off..off + buf.len()]);
            Ok(())
        }
        fn load(&mut self, _: u64, buf: &mut [u8]) -> Result<(), BusFault> {
            buf.copy_from_slice(&self.word[..buf.len()]);
            Ok(())
        }
        fn store(&mut self, _: u64, bytes: &[u8]) -> Result<(), BusFault> {
            self.word[..bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
        fn load_acquire(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
            self.acquires += 1;
            self.load(addr, buf)
        }
        fn store_release(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
            self.releases += 1;
            self.store(addr, bytes)
        }
        fn fence(&mut self) {
            self.fences += 1;
        }
        fn compare_exchange(&mut self, _: u64, _: &mut [u8], _: &[u8]) -> Result<bool, BusFault> {
            Ok(true)
        }
        fn time(&mut self) -> u64 {
            0
        }
    }

    // dmb ish; dsb ishst; isb; sb; stlr x0, [x1]; ldar x2, [x1]; ldapr x3, [x1]
    let words = [0xd503_3bbf_u32, 0xd503_3a9f, 0xd503_3fdf, 0xd503_30ff, 0xc89f_fc20, 0xc8df_fc22, 0xf8bf_c023];
    let mut bus = TraceBus {
        code: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
        ..TraceBus::default()
    };
    let mut cpu = Cpu::new(0);
    cpu.set_x(0, 0x0123_4567_89ab_cdef);
    cpu.set_x(1, 0x1000);
    assert_eq!(run(&mut cpu, &mut bus, words.len() as u64), Event::Budget);
    assert_eq!((bus.fences, bus.releases, bus.acquires), (2, 1, 2));
    assert_eq!((cpu.x(2), cpu.x(3)), (0x0123_4567_89ab_cdef, 0x0123_4567_89ab_cdef));
}
