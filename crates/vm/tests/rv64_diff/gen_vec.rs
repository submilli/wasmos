//! Vector (RVV 1.0, `VLEN = 128`, `ELEN = 64`) instruction generator for differential tests.
//!
//! Emits strictly spec-compliant RVV 1.0 instructions:
//! - In `ModelScope::ReferenceModels`, `vta` and `vma` are kept at 0 (undisturbed) and `AVL <= VLMAX`
//!   so Sail, Spike, the interpreter, and the translator agree bit-for-bit on every tail and
//!   inactive element (`docs/abi.md` §12.5).
//! - Register groups are aligned to `max(1, EMUL)` and destination groups never illegally
//!   overlap source or mask groups (`v0`).

use super::asm::{addi, csr, vmem, vop, vsetivli, vsetvl, vsetvli, CodeBuf};
use super::gen::ModelScope;
use super::state::{Rng, S_ADDR, S_SCRATCH, T_TMP, WORK_GPRS};

const IVV: u32 = 0;
const FVV: u32 = 1;
const MVV: u32 = 2;
const IVI: u32 = 3;
const IVX: u32 = 4;
const FVF: u32 = 5;
const MVX: u32 = 6;

#[derive(Clone, Copy)]
pub struct VecCfg {
    pub sew_bytes: u8, // 1, 2, 4, 8
    pub lmul_log2: i8, // -2..=2 (keeps 4+ disjoint groups in v0..v31 even when widening)
}

impl VecCfg {
    pub fn vtype_bits(self, vta: bool, vma: bool) -> u32 {
        let sew_code: u32 = match self.sew_bytes {
            1 => 0,
            2 => 1,
            4 => 2,
            _ => 3,
        };
        let lmul_code: u32 = match self.lmul_log2 {
            0 => 0,
            1 => 1,
            2 => 2,
            -2 => 6,
            -1 => 7,
            _ => 0,
        };
        u32::from(vma) << 7 | u32::from(vta) << 6 | sew_code << 3 | lmul_code
    }

    pub fn vlmax(self) -> u8 {
        let base = 16_i32 / i32::from(self.sew_bytes);
        if self.lmul_log2 >= 0 {
            (base << self.lmul_log2) as u8
        } else {
            (base >> (-self.lmul_log2)) as u8
        }
    }

    fn group_regs(self, scale_2x: bool) -> u8 {
        let eff = self.lmul_log2 + i8::from(scale_2x);
        if eff <= 0 { 1 } else { 1 << eff }
    }
}

const VALID_CFGS: &[VecCfg] = &[
    VecCfg { sew_bytes: 1, lmul_log2: -2 },
    VecCfg { sew_bytes: 1, lmul_log2: -1 },
    VecCfg { sew_bytes: 1, lmul_log2: 0 },
    VecCfg { sew_bytes: 1, lmul_log2: 1 },
    VecCfg { sew_bytes: 2, lmul_log2: -2 },
    VecCfg { sew_bytes: 2, lmul_log2: -1 },
    VecCfg { sew_bytes: 2, lmul_log2: 0 },
    VecCfg { sew_bytes: 2, lmul_log2: 1 },
    VecCfg { sew_bytes: 4, lmul_log2: -1 },
    VecCfg { sew_bytes: 4, lmul_log2: 0 },
    VecCfg { sew_bytes: 4, lmul_log2: 1 },
    VecCfg { sew_bytes: 8, lmul_log2: 0 },
    VecCfg { sew_bytes: 8, lmul_log2: 1 },
];

fn overlaps(a: u8, a_len: u8, b: u8, b_len: u8) -> bool {
    a < b + b_len && b < a + a_len
}

/// Picks an aligned register group `!= 0` disjoint from up to two existing groups.
fn pick_disjoint_group(
    rng: &mut Rng,
    align: u8,
    avoid1: (u8, u8),
    avoid2: (u8, u8),
) -> u8 {
    let mut cands = Vec::new();
    let mut r = align;
    while u16::from(r) + u16::from(align) <= 32 {
        if !overlaps(r, align, 0, 1)
            && !overlaps(r, align, avoid1.0, avoid1.1)
            && !overlaps(r, align, avoid2.0, avoid2.1)
        {
            cands.push(r);
        }
        r += align;
    }
    rng.pick(&cands)
}

pub fn emit_vset(code: &mut CodeBuf, rng: &mut Rng, scope: ModelScope) -> VecCfg {
    let cfg = rng.pick(VALID_CFGS);
    let (vta, vma) = match scope {
        ModelScope::ReferenceModels => (false, false),
        ModelScope::WasmOsOnly => (rng.coin(1, 2), rng.coin(1, 2)),
    };
    let vtype = cfg.vtype_bits(vta, vma);
    let vlmax = cfg.vlmax();
    let avl = match scope {
        ModelScope::ReferenceModels => rng.range_i32(0, i32::from(vlmax)) as u8,
        ModelScope::WasmOsOnly => rng.range_i32(0, i32::from(vlmax) * 2 + 4) as u8,
    };
    let rd = if rng.coin(1, 3) { 0 } else { rng.pick(&WORK_GPRS) };
    match rng.below(3) {
        0 if avl < 32 => {
            code.emit32(vsetivli(rd, avl, vtype));
        }
        1 => {
            code.emit32(addi(T_TMP, 0, i32::from(avl)));
            code.emit32(vsetvli(rd, T_TMP, vtype));
        }
        _ => {
            code.emit32(addi(T_TMP, 0, i32::from(avl)));
            code.emit32(addi(S_ADDR, 0, vtype as i32));
            code.emit32(vsetvl(rd, T_TMP, S_ADDR));
        }
    }
    cfg
}

pub fn emit_vec_step(code: &mut CodeBuf, rng: &mut Rng, cfg: &mut VecCfg, scope: ModelScope) {
    if rng.coin(1, 5) {
        *cfg = emit_vset(code, rng, scope);
        return;
    }
    let align = cfg.group_regs(false);
    let vs2 = pick_disjoint_group(rng, align, (0, 0), (0, 0));
    let vs1 = pick_disjoint_group(rng, align, (vs2, align), (0, 0));
    let vd_same = if rng.coin(1, 3) {
        vs2
    } else {
        pick_disjoint_group(rng, align, (vs2, align), (vs1, align))
    };
    let vd_disjoint = pick_disjoint_group(rng, align, (vs2, align), (vs1, align));
    let vm = rng.coin(2, 3); // `true` = unmasked, `false` = masked by `v0.t`
    let xrs = rng.pick(&WORK_GPRS);
    let frs = rng.below(32) as u8;
    let simm5 = (rng.below(32) as u8) & 0x1f;

    match rng.below(10) {
        // 1. Same-width integer / bit / shift (.vv, .vx, .vi)
        0 | 1 => {
            let choices: &[(u32, u32)] = &[
                (0x00, IVV), (0x00, IVX), (0x00, IVI), // vadd
                (0x02, IVV), (0x02, IVX),              // vsub
                (0x03, IVX), (0x03, IVI),              // vrsub
                (0x04, IVV), (0x05, IVV), (0x06, IVX), (0x07, IVX), // vmin[u]/vmax[u]
                (0x09, IVV), (0x0a, IVI), (0x0b, IVX), // vand/vor/vxor
                (0x25, IVV), (0x25, IVI), (0x28, IVV), (0x29, IVI), // vsll/vsrl/vsra
                (0x20, IVV), (0x21, IVI), (0x22, IVX), (0x23, IVV), // vsadd[u]/vssub[u]
            ];
            let (f6, f3) = rng.pick(choices);
            let src1 = match f3 {
                IVV => vs1,
                IVX => xrs,
                _ => simm5,
            };
            code.emit32(vop(f6, vm, vs2, src1, f3, vd_same));
        }
        // 2. Integer multiply / divide / MACC + fixed-point rounding (`vxrm`)
        2 => {
            let vxrm = rng.below(4) as u8;
            code.emit32(csr(5, 0x00a, vxrm, 0)); // csrrwi x0, vxrm, imm
            let choices: &[(u32, u32)] = &[
                (0x25, MVV), (0x24, MVV), (0x26, MVX), (0x27, MVV), // vmul*
                (0x20, MVV), (0x21, MVX), (0x22, MVV), (0x23, MVX), // vdiv[u]/vrem[u]
                (0x2d, MVV), (0x2f, MVX), (0x29, MVV), (0x2b, MVX), // vmacc/vnmsac/vmadd/vnmsub
                (0x08, MVV), (0x09, MVX), (0x0a, MVV), (0x0b, MVX), // vaadd[u]/vasub[u]
                (0x27, IVV), (0x2a, IVI), (0x2b, IVV),              // vsmul/vssrl/vssra
            ];
            let (f6, f3) = rng.pick(choices);
            let src1 = match f3 {
                IVV | MVV => vs1,
                IVX | MVX => xrs,
                _ => simm5,
            };
            code.emit32(vop(f6, vm, vs2, src1, f3, vd_same));
        }
        // 3. Widening & narrowing integer ops (SEW <= 32, LMUL <= 2)
        3 if cfg.sew_bytes <= 4 && cfg.lmul_log2 <= 1 => {
            let w_align = cfg.group_regs(true);
            let w_vd = pick_disjoint_group(rng, w_align, (vs2, align), (vs1, align));
            let w_ops: &[(u32, u32)] = &[
                (0x30, MVV), (0x31, MVV), (0x32, MVX), (0x33, MVX), // vwadd[u]/vwsub[u]
                (0x38, MVV), (0x3a, MVV), (0x3b, MVX),              // vwmul*
                (0x3c, MVV), (0x3d, MVX),                           // vwmacc[u]
            ];
            let (f6, f3) = rng.pick(w_ops);
            let src1 = if f3 == MVV { vs1 } else { xrs };
            code.emit32(vop(f6, vm, vs2, src1, f3, w_vd));
            // Follow with a narrowing shift or clip back into `vd_disjoint`.
            let n_vd = pick_disjoint_group(rng, align, (w_vd, w_align), (vs1, align));
            let n_f6 = rng.pick(&[0x2c, 0x2d, 0x2e, 0x2f]);
            code.emit32(vop(n_f6, vm, w_vd, simm5 & 7, IVI, n_vd));
        }
        // 4. Carry/borrow, integer comparisons (may write `v0`), mask logic & scans
        4 => {
            let cmp_f6 = rng.pick(&[0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d]);
            let mask_dst = if rng.coin(1, 2) { 0 } else { vd_disjoint };
            code.emit32(vop(cmp_f6, vm, vs2, vs1, IVV, mask_dst));
            match rng.below(5) {
                0 => {
                    // vadc.vvm / vsbc.vvm (vm bit MUST be 0, vd != 0)
                    let f6 = if rng.coin(1, 2) { 0x10 } else { 0x12 };
                    code.emit32(vop(f6, false, vs2, vs1, IVV, vd_disjoint));
                }
                1 => {
                    // vmerge.vvm / vmv.v.v
                    code.emit32(vop(0x17, false, vs2, vs1, IVV, vd_disjoint));
                }
                2 => {
                    // Mask logical (`vmand`, `vmor`, `vmxor`, `vmxnor`, ...)
                    let f6 = rng.pick(&[0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f]);
                    code.emit32(vop(f6, true, vs2, vs1, MVV, mask_dst));
                }
                3 => {
                    // `vcpop.m`, `vfirst.m`, `viota.m`, `vid.v`, `vmsbf.m`, `vmsof.m`, `vmsif.m`
                    let dst_gpr = rng.pick(&WORK_GPRS);
                    code.emit32(vop(0x10, vm, vs2, 0x10, MVV, dst_gpr)); // vcpop.m
                    code.emit32(vop(0x10, vm, vs2, 0x11, MVV, dst_gpr)); // vfirst.m
                    code.emit32(vop(0x14, vm, vs2, 0x10, MVV, vd_disjoint)); // viota.m
                }
                _ => {
                    let sub = rng.pick(&[1_u8, 2, 3]);
                    code.emit32(vop(0x14, vm, vs2, sub, MVV, vd_disjoint)); // vmsbf/vmsof/vmsif
                }
            }
        }
        // 5. Reductions & scalar moves
        5 => {
            let red_f6 = rng.pick(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
            code.emit32(vop(red_f6, vm, vs2, vs1, MVV, vd_disjoint));
            let dst_gpr = rng.pick(&WORK_GPRS);
            code.emit32(vop(0x10, true, vd_disjoint, 0, MVV, dst_gpr)); // vmv.x.s
            code.emit32(vop(0x10, true, 0, xrs, MVX, vd_disjoint)); // vmv.s.x
        }
        // 6. Permutations: slides, gather, compress, whole-register move
        6 => match rng.below(5) {
            0 => {
                code.emit32(vop(0x0e, vm, vs2, simm5 & 7, IVI, vd_disjoint)); // vslideup.vi
            }
            1 => {
                code.emit32(vop(0x0f, vm, vs2, simm5 & 7, IVI, vd_disjoint)); // vslidedown.vi
            }
            2 => {
                let f6 = if rng.coin(1, 2) { 0x0e } else { 0x0f };
                code.emit32(vop(f6, vm, vs2, xrs, MVX, vd_disjoint)); // vslide1up/down.vx
            }
            3 => {
                code.emit32(vop(0x0c, vm, vs2, vs1, IVV, vd_disjoint)); // vrgather.vv
            }
            _ => {
                code.emit32(vop(0x17, true, vs2, vs1, MVV, vd_disjoint)); // vcompress.vm
            }
        },
        // 7 & 8. Vector floating point (SEW = 32 or 64)
        7 | 8 => {
            if cfg.sew_bytes < 4 {
                // Switch to SEW=32 or SEW=64 for FP vector ops.
                let new_sew = if rng.coin(1, 2) { 4 } else { 8 };
                let fp_cfg = VecCfg { sew_bytes: new_sew, lmul_log2: 0 };
                code.emit32(vsetivli(0, fp_cfg.vlmax(), fp_cfg.vtype_bits(false, false)));
                *cfg = fp_cfg;
            }
            let f_align = cfg.group_regs(false);
            let f_vs2 = pick_disjoint_group(rng, f_align, (0, 0), (0, 0));
            let f_vs1 = pick_disjoint_group(rng, f_align, (f_vs2, f_align), (0, 0));
            let f_vd = pick_disjoint_group(rng, f_align, (f_vs2, f_align), (f_vs1, f_align));
            match rng.below(6) {
                0 | 1 => {
                    let ops: &[(u32, u32)] = &[
                        (0x00, FVV), (0x00, FVF), (0x02, FVV), (0x27, FVF), // vfadd/vfsub/vfrsub
                        (0x24, FVV), (0x20, FVV), (0x21, FVF),              // vfmul/vfdiv/vfrdiv
                        (0x04, FVV), (0x06, FVF),                           // vfmin/vfmax
                        (0x08, FVV), (0x09, FVF), (0x0a, FVV),              // vfsgnj*
                        (0x2c, FVV), (0x2d, FVF), (0x2e, FVV), (0x2f, FVF), // vfmacc*
                    ];
                    let (f6, f3) = rng.pick(ops);
                    let src1 = if f3 == FVV { f_vs1 } else { frs };
                    code.emit32(vop(f6, vm, f_vs2, src1, f3, f_vd));
                }
                2 => {
                    let u_sub = rng.pick(&[0_u8, 4, 5, 0x10]); // vfsqrt, vfrsqrt7, vfrec7, vfclass
                    code.emit32(vop(0x13, vm, f_vs2, u_sub, FVV, f_vd));
                }
                3 => {
                    // Same-width conversions (`vfcvt.{xu,x,rtz.xu,rtz.x}.f.v`, `vfcvt.f.{xu,x}.v`)
                    let cvt = rng.pick(&[0_u8, 1, 2, 3, 6, 7]);
                    code.emit32(vop(0x12, vm, f_vs2, cvt, FVV, f_vd));
                }
                4 if cfg.sew_bytes == 4 && cfg.lmul_log2 <= 1 => {
                    // Widening FP (`vfwadd`, `vfwmul`, `vfwcvt`) + narrowing (`vfncvt.f.f.w`, `vfncvt.rod.f.f.w`)
                    let w_align = cfg.group_regs(true);
                    let w_vd = pick_disjoint_group(rng, w_align, (f_vs2, f_align), (f_vs1, f_align));
                    let wf6 = rng.pick(&[0x30, 0x32, 0x38, 0x3c]);
                    code.emit32(vop(wf6, vm, f_vs2, f_vs1, FVV, w_vd));
                    let n_vd = pick_disjoint_group(rng, f_align, (w_vd, w_align), (f_vs1, f_align));
                    let n_sub = rng.pick(&[0x10_u8, 0x11, 0x14, 0x15, 0x16, 0x17]);
                    code.emit32(vop(0x12, vm, w_vd, n_sub, FVV, n_vd));
                }
                _ => {
                    // Ordered FP reduction (`vfredosum.vs`, `vfredmin.vs`, `vfredmax.vs`) + scalar float move
                    let rf6 = rng.pick(&[0x03, 0x05, 0x07]);
                    code.emit32(vop(rf6, vm, f_vs2, f_vs1, FVV, f_vd));
                    code.emit32(vop(0x10, true, f_vd, 0, FVV, frs)); // vfmv.f.s
                    code.emit32(vop(0x10, true, 0, frs, FVF, f_vd)); // vfmv.s.f
                }
            }
        }
        // 9. Vector unit-stride, strided, whole-register, and mask loads/stores inside scratch
        _ => {
            let width_code = match cfg.sew_bytes {
                1 => 0,
                2 => 5,
                4 => 6,
                _ => 7,
            };
            let off = (rng.below(16) * 8) as i32; // 0..=120 inside 256 B scratch (room for LMUL=2, 32 B)
            code.emit32(addi(S_ADDR, S_SCRATCH, off));
            match rng.below(4) {
                0 => {
                    let store = rng.coin(1, 2);
                    code.emit32(vmem(store, 1, 0, vm, 0, S_ADDR, width_code, vd_disjoint));
                }
                1 if cfg.lmul_log2 <= 0 => {
                    // Strided load/store with small positive stride (e.g. `sew` or `2 * sew`, <= 128 B span)
                    let stride = i32::from(cfg.sew_bytes);
                    code.emit32(addi(T_TMP, 0, stride));
                    let store = rng.coin(1, 2);
                    code.emit32(vmem(store, 1, 2, vm, T_TMP, S_ADDR, width_code, vd_disjoint));
                }
                2 => {
                    // Mask load or store (`vlm.v` / `vsm.v`)
                    let store = rng.coin(1, 2);
                    code.emit32(vmem(store, 1, 0, true, 0x0b, S_ADDR, 0, vd_disjoint));
                }
                _ => {
                    // Whole-register load (`vl1re8.v` / `vl2re8.v`)
                    let nf = if align >= 2 { 2 } else { 1 };
                    code.emit32(vmem(false, nf, 0, true, 8, S_ADDR, 0, vd_disjoint));
                }
            }
        }
    }
}
