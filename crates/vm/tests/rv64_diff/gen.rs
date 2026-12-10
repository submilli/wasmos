//! Deterministic RV64IMAFDCV multi-function program generator (`arch-plan.md` M4-13).

use super::asm::*;
use super::gen_scalar::{
    emit_atomic_op, emit_compressed_op, emit_diamond_branch, emit_float_op, emit_int_op,
    emit_mul_div_op, emit_scalar_mem_op,
};
use super::gen_vec::{emit_vec_step, VecCfg};
use super::state::{
    build_work_area, Rng, ATOMIC_OFF, FPR_INIT_OFF, GPR_INIT_OFF, SCRATCH_OFF, SIG_WORDS, S_ADDR,
    S_ATOMIC, S_LOOP, S_PCBASE, S_SCRATCH, T_TMP, VPR_INIT_OFF, WORK_GPRS,
};

/// Which models a generated batch will be compared across.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelScope {
    /// Compared across `run`, `run_cached`, the WasmOS translator, Sail, AND Spike:
    /// omits FP accrued exception flags (`fflags`) and non-RNE arithmetic rounding modes
    /// (`arch-plan.md` M4-03 / M4-13) and uses undisturbed RVV modes (`vta=0, vma=0`, `AVL <= VLMAX`).
    ReferenceModels,
    /// Compared across `run`, `run_cached`, and the WasmOS translator on all CI hosts:
    /// additionally exercises `fcsr`/`frm`/`fflags` CSR bit manipulation, ignored non-RNE
    /// arithmetic rounding modes, RVV `vta`/`vma` flags, and `AVL > VLMAX`.
    WasmOsOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    IntAndBranch,
    MulDivAndMem,
    Atomics,
    Float,
    Vector,
    FullMix,
}

pub const ALL_PROFILES: [Profile; 6] = [
    Profile::IntAndBranch,
    Profile::MulDivAndMem,
    Profile::Atomics,
    Profile::Float,
    Profile::Vector,
    Profile::FullMix,
];

/// One generated multi-function program (`entry`, `sub_0`, `sub_1`) and its initial `WorkArea`.
pub struct GeneratedProgram {
    pub seed: u64,
    pub profile: Profile,
    pub code: Vec<u8>,
    /// Byte offsets inside `code` of functions (`0` = `entry`, plus `sub_0`, `sub_1`).
    pub func_offsets: Vec<usize>,
    pub work_area: Vec<u8>,
}

pub struct Batch {
    pub name: String,
    pub programs: Vec<GeneratedProgram>,
}

impl Batch {
    pub fn generate(base_seed: u64, scope: ModelScope, per_profile: usize) -> Self {
        let mut programs = Vec::with_capacity(ALL_PROFILES.len() * per_profile);
        let mut idx = 0_u64;
        for &profile in &ALL_PROFILES {
            for _ in 0..per_profile {
                let seed = base_seed
                    .wrapping_add(idx.wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    ^ 0xd1b5_4a32_d192_ed03;
                programs.push(generate_one(seed, profile, scope));
                idx += 1;
            }
        }
        Self {
            name: format!("seed_{base_seed:#x}_{scope:?}"),
            programs,
        }
    }

    pub fn expected_sig_words(&self) -> usize {
        self.programs.len() * SIG_WORDS
    }
}

pub fn generate_one(seed: u64, profile: Profile, scope: ModelScope) -> GeneratedProgram {
    let mut rng = Rng::new(seed);
    let work_area = build_work_area(&mut rng);
    let mut code = CodeBuf::default();

    // `entry(a0 = &work_area, a1 = &sig_out)`: first instruction at offset 0 captures `S_PCBASE`.
    code.emit32(auipc(S_PCBASE, 0));
    code.emit32(addi(SP, SP, -128));
    code.emit32(sd(RA, SP, 0));
    code.emit32(sd(11, SP, 8)); // save `a1` (`sig_out`)
    // Seed stack scratch `16(sp)..128(sp)` from `work_area` so `c.lwsp`/`c.ldsp`/`c.fldsp` are deterministic.
    for slot in (16..128).step_by(8) {
        code.emit32(ld(T_TMP, 10, slot));
        code.emit32(sd(T_TMP, SP, slot));
    }
    code.emit32(addi(S_SCRATCH, 10, SCRATCH_OFF as i32));
    code.emit32(addi(S_ATOMIC, 10, ATOMIC_OFF as i32));

    // Initialize `f0..f31` and `fcsr`.
    for f in 0..32_u8 {
        code.emit32(fload(1, f, 10, (FPR_INIT_OFF + usize::from(f) * 8) as i32));
    }
    code.emit32(csr(5, 0x003, 0, 0)); // csrrwi x0, fcsr, 0

    // Initialize `v0..v31`, `vcsr = 0`, and default `vtype` (`e32, m1, tu, mu`).
    code.emit32(addi(T_TMP, 10, VPR_INIT_OFF as i32));
    for group in [0_u8, 8, 16, 24] {
        code.emit32(vmem(false, 8, 0, true, 8, T_TMP, 0, group)); // vl8re8.v
        if group < 24 {
            code.emit32(addi(T_TMP, T_TMP, 128));
        }
    }
    code.emit32(csr(5, 0x00f, 0, 0)); // csrrwi x0, vcsr, 0
    let mut vcfg = VecCfg { sew_bytes: 4, lmul_log2: 0 };
    code.emit32(vsetivli(0, 4, vcfg.vtype_bits(false, false)));

    // Load all 16 `WORK_GPRS` last (`a0`/`x10` is among them, so hold `a0` in `S_ADDR`).
    code.emit32(addi(S_ADDR, 10, 0));
    for (i, &reg) in WORK_GPRS.iter().enumerate() {
        code.emit32(ld(reg, S_ADDR, (GPR_INIT_OFF + i * 8) as i32));
    }

    // Pre-Loop body + direct call to `sub_0` + PC-relative indirect `jalr` call to `sub_1`.
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 18);
    let call_sub0 = code.emit32(0); // patched to `jal ra, sub_0`

    // Bounded backward loop (2..=4 iterations) exercising loop headers & decode cache reuse.
    // Re-establish `vcfg` at `loop_top` so every iteration starts with the `vtype` matching `vcfg`.
    let trips = rng.range_i32(2, 4);
    code.emit32(addi(S_LOOP, 0, trips));
    let loop_top = code.len();
    code.emit32(vsetivli(0, vcfg.vlmax().min(16), vcfg.vtype_bits(false, false)));
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 14);
    code.emit32(addi(S_LOOP, S_LOOP, -1));
    let loop_back = code.emit32(0);
    code.patch_b(loop_back, 1, S_LOOP, 0, loop_top); // bne S_LOOP, x0, loop_top

    // Indirect call `jalr ra, T_TMP, 0` to `sub_1` via `auipc` + `addi`.
    let ind_auipc = code.emit32(auipc(T_TMP, 0));
    let ind_addi = code.emit32(0);
    code.emit32(jalr(RA, T_TMP, 0));
    code.emit32(vsetivli(0, vcfg.vlmax().min(16), vcfg.vtype_bits(false, false)));
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 12);

    // Epilogue: write the 164-word `Signature` at `8(sp)` (`sig_out`).
    code.emit32(ld(S_ADDR, SP, 8));
    for (i, &reg) in WORK_GPRS.iter().enumerate() {
        code.emit32(sd(reg, S_ADDR, (i * 8) as i32));
    }
    for f in 0..32_u8 {
        code.emit32(fstore(1, f, S_ADDR, ((16 + usize::from(f)) * 8) as i32));
    }
    code.emit32(addi(T_TMP, S_ADDR, 48 * 8));
    for group in [0_u8, 8, 16, 24] {
        code.emit32(vmem(true, 8, 0, true, 8, T_TMP, 0, group)); // vs8re8.v
        if group < 24 {
            code.emit32(addi(T_TMP, T_TMP, 128));
        }
    }
    for (slot, csr_num) in [(112, 0xc20), (113, 0xc21), (114, 0x009), (115, 0x00a)] {
        code.emit32(csr(2, csr_num, 0, T_TMP));
        if slot == 115 && scope == ModelScope::WasmOsOnly {
            // Mix `fcsr` into high bits of slot 115 when testing WasmOS-only CSR semantics.
            code.emit32(csr(2, 0x003, 0, S_LOOP));
            code.emit32(i_type(0x13, 1, S_LOOP, S_LOOP, 8)); // slli S_LOOP, S_LOOP, 8
            code.emit32(r_type(0x33, 6, 0, T_TMP, T_TMP, S_LOOP)); // or
        }
        code.emit32(sd(T_TMP, S_ADDR, slot * 8));
    }
    for i in 0..32_i32 {
        code.emit32(ld(T_TMP, S_SCRATCH, i * 8));
        code.emit32(sd(T_TMP, S_ADDR, (116 + i) * 8));
    }
    for i in 0..16_i32 {
        code.emit32(ld(T_TMP, S_ATOMIC, i * 8));
        code.emit32(sd(T_TMP, S_ADDR, (148 + i) * 8));
    }
    code.emit32(ld(RA, SP, 0));
    code.emit32(addi(SP, SP, 128));
    code.emit16(c_ret());
    code.align4();

    // Helper function `sub_0`: allocates its own 128 B frame, calls `sub_1`, returns.
    let sub0_off = code.len();
    code.emit32(addi(SP, SP, -128));
    code.emit32(sd(RA, SP, 0));
    code.emit32(sd(S_PCBASE, SP, 8));
    for slot in (16..128).step_by(8) {
        code.emit32(ld(T_TMP, S_SCRATCH, slot));
        code.emit32(sd(T_TMP, SP, slot));
    }
    code.emit32(auipc(S_PCBASE, 0));
    code.emit32(vsetivli(0, vcfg.vlmax().min(16), vcfg.vtype_bits(false, false)));
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 10);
    let sub0_call_sub1 = code.emit32(0);
    code.emit32(vsetivli(0, vcfg.vlmax().min(16), vcfg.vtype_bits(false, false)));
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 8);
    code.emit32(ld(S_PCBASE, SP, 8));
    code.emit32(ld(RA, SP, 0));
    code.emit32(addi(SP, SP, 128));
    code.emit16(c_ret());
    code.align4();

    // Leaf helper function `sub_1`: allocates its own 128 B frame.
    let sub1_off = code.len();
    code.emit32(addi(SP, SP, -128));
    code.emit32(sd(S_PCBASE, SP, 0));
    for slot in (16..128).step_by(8) {
        code.emit32(ld(T_TMP, S_SCRATCH, slot));
        code.emit32(sd(T_TMP, SP, slot));
    }
    code.emit32(auipc(S_PCBASE, 0));
    code.emit32(vsetivli(0, vcfg.vlmax().min(16), vcfg.vtype_bits(false, false)));
    emit_sequence(&mut code, &mut rng, profile, scope, &mut vcfg, 12);
    code.emit32(ld(S_PCBASE, SP, 0));
    code.emit32(addi(SP, SP, 128));
    code.emit16(c_ret());
    code.align4();

    code.patch_j(call_sub0, RA, sub0_off);
    code.patch_j(sub0_call_sub1, RA, sub1_off);
    let delta = (sub1_off as i64) - (ind_auipc as i64);
    let hi = (delta + 0x800) >> 12;
    let lo = delta - (hi << 12);
    let patched_auipc = auipc(T_TMP, (hi as u32) & 0xf_ffff);
    let patched_addi = addi(T_TMP, T_TMP, lo as i32);
    let mut final_code = code.into_bytes();
    final_code[ind_auipc..ind_auipc + 4].copy_from_slice(&patched_auipc.to_le_bytes());
    final_code[ind_addi..ind_addi + 4].copy_from_slice(&patched_addi.to_le_bytes());

    // Sanity check: every instruction we generated decodes to a legal `wasmos_rv64` instruction.
    verify_decoded_functions(&final_code, &[0, sub0_off, sub1_off]);

    GeneratedProgram {
        seed,
        profile,
        code: final_code,
        func_offsets: vec![0, sub0_off, sub1_off],
        work_area,
    }
}

fn verify_decoded_functions(code: &[u8], starts: &[usize]) {
    use wasmos_rv64::decode::{decode, Op};
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(code.len());
        let mut pc = start;
        while pc < end {
            let inst = decode(&code[pc..end])
                .unwrap_or_else(|| panic!("truncated instruction at {pc:#x}"));
            assert_ne!(
                inst.op,
                Op::Illegal,
                "generator emitted Op::Illegal at {pc:#x}: {:02x?}",
                &code[pc..pc + usize::from(inst.len)]
            );
            pc += usize::from(inst.len);
        }
    }
}

fn emit_sequence(
    code: &mut CodeBuf,
    rng: &mut Rng,
    profile: Profile,
    scope: ModelScope,
    vcfg: &mut VecCfg,
    steps: usize,
) {
    for _ in 0..steps {
        let cat = match profile {
            Profile::IntAndBranch => rng.pick(&[0, 0, 1, 2]),
            Profile::MulDivAndMem => rng.pick(&[0, 1, 3, 3, 4, 4]),
            Profile::Atomics => rng.pick(&[0, 4, 5, 5, 5]),
            Profile::Float => rng.pick(&[0, 1, 6, 6, 6]),
            Profile::Vector => rng.pick(&[0, 7, 7, 7, 7]),
            Profile::FullMix => rng.below(8),
        };
        match cat {
            0 => emit_int_op(code, rng),
            1 => emit_compressed_op(code, rng),
            2 => emit_diamond_branch(code, rng),
            3 => emit_mul_div_op(code, rng),
            4 => emit_scalar_mem_op(code, rng),
            5 => emit_atomic_op(code, rng),
            6 => emit_float_op(code, rng, scope),
            _ => emit_vec_step(code, rng, vcfg, scope),
        }
    }
}
