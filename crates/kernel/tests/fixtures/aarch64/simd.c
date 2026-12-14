// A `linux/aarch64` program that uses Advanced SIMD (`docs/abi.md` section 18): the
// intrinsics of `<arm_neon.h>` for lane arithmetic on integers and floats, reductions,
// compares and bit selects, table lookups, shifts, widening and narrowing, saturating
// arithmetic, loads and stores (interleaved ones included), permutations, conversions between
// integers and floats, and bit counts; the CRC32 instructions; loops the compiler vectorizes;
// and the vector registers across a signal handler, a `fork` and threads that preempt each
// other.
//
// Every line it prints is the same on any AArch64 processor, so `simd.expected` is the output
// of a native build of this file on an arm64 host (README.md). A result is printed as the
// bytes of its register, the most significant first, under the expression that made it.
// Nothing here makes a NaN other than the default one, which is all the translator's
// floating-point unit ever makes.
//
// See README.md for how the binary was built.
#pragma STDC FP_CONTRACT OFF
#include <arm_acle.h>
#include <arm_neon.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/auxv.h>
#endif

// Not inlined: a result is a whole register stored to memory, not the lanes the compiler
// could pick out of the operands.
__attribute__((noinline)) static void show(const char *what, const void *value, size_t len) {
    const unsigned char *bytes = value;
    printf("%s = ", what);
    for (size_t i = len; i-- > 0;) printf("%02x", bytes[i]);
    putchar('\n');
}

#define SHOW(e)                                                                                    \
    do {                                                                                           \
        __typeof__(e) v_ = (e);                                                                    \
        show(#e, &v_, sizeof v_);                                                                  \
    } while (0)

// --- operands ---
//
// None of these is `static` or `const`: the compiler has to load them, so every result is
// computed by the program and not by the compiler.

uint8_t u8a[16] = {0, 255, 128, 127, 1, 200, 100, 16, 0x0f, 0xf0, 0x55, 0xaa, 3, 250, 64, 129};
uint8_t u8b[16] = {0, 255, 128, 1, 255, 100, 200, 17, 0xf0, 0x0f, 0xaa, 0xaa, 5, 10, 64, 127};
uint16_t u16a[8] = {0x8000, 0x7fff, 0xffff, 0, 1234, 40000, 0x00ff, 0x4000};
uint16_t u16b[8] = {0x8000, 0x7fff, 1, 0xffff, 4321, 30000, 0xff00, 0x4000};
uint32_t u32a[4] = {0x80000000, 0x7fffffff, 123456789, 0xfffffff0};
uint32_t u32b[4] = {0x80000000, 0x7fffffff, 987654321, 0x20};
uint64_t u64a[2] = {0x8000000000000000, 0x0123456789abcdef};
uint64_t u64b[2] = {0x8000000000000000, 0xfedcba9876543210};
float f32a[4] = {1.5f, -2.25f, 0.0f, -0.0f};
float f32b[4] = {0.5f, 4.0f, -1.0f, 0.0f};
float f32c[4] = {1e10f, 3.999f, -3.5f, 2.5f};
float f32d[4] = {3.0f, -0.001f, 0.5f, -0.5f};
float f32n[4] = {__builtin_nanf(""), 1.0f, __builtin_inff(), -__builtin_inff()};
double f64a[2] = {1.5, -2.25};
double f64b[2] = {3.0, 0.1};
double f64c[2] = {1e300, -4294967296.5};
// Shift counts for the shifts by a register: negative ones shift right.
int8_t sh8[16] = {0, 1, 2, 7, 8, 9, -1, -2, -7, -8, -9, 3, -3, 4, -4, 100};
int16_t sh16[8] = {0, 1, 15, 16, -1, -15, -16, 5};
int32_t sh32[4] = {3, -3, 31, -32};
int64_t sh64[2] = {63, -63};
// Table indices, some of them past the table's end.
uint8_t idx[16] = {15, 14, 0, 1, 16, 31, 32, 255, 7, 7, 8, 63, 64, 3, 2, 1};
uint32_t scalar32 = 0xdeadbeef;
uint64_t scalar64 = 0x0011223344556677;

#define A8 vld1q_u8(u8a)
#define B8 vld1q_u8(u8b)
#define A16 vld1q_u16(u16a)
#define B16 vld1q_u16(u16b)
#define A32 vld1q_u32(u32a)
#define B32 vld1q_u32(u32b)
#define A64 vld1q_u64(u64a)
#define B64 vld1q_u64(u64b)
#define SA8 vreinterpretq_s8_u8(A8)
#define SB8 vreinterpretq_s8_u8(B8)
#define SA16 vreinterpretq_s16_u16(A16)
#define SB16 vreinterpretq_s16_u16(B16)
#define SA32 vreinterpretq_s32_u32(A32)
#define SB32 vreinterpretq_s32_u32(B32)
#define SA64 vreinterpretq_s64_u64(A64)
#define SB64 vreinterpretq_s64_u64(B64)
#define FA vld1q_f32(f32a)
#define FB vld1q_f32(f32b)
#define FC vld1q_f32(f32c)
#define FD vld1q_f32(f32d)
#define FN vld1q_f32(f32n)
#define DA vld1q_f64(f64a)
#define DB vld1q_f64(f64b)
#define DC vld1q_f64(f64c)
#define IDX vld1q_u8(idx)

__attribute__((noinline)) static void integer_arithmetic(void) {
    puts("-- integer arithmetic");
    SHOW(vaddq_u8(A8, B8));
    SHOW(vsubq_u16(A16, B16));
    SHOW(vaddq_u64(A64, B64));
    SHOW(vsubq_u32(A32, B32));
    SHOW(vmulq_u8(A8, B8));
    SHOW(vmulq_u16(A16, B16));
    SHOW(vmulq_u32(A32, B32));
    SHOW(vmlaq_u16(A16, B16, A16));
    SHOW(vmlsq_u32(A32, B32, A32));
    SHOW(vnegq_s32(SA32));
    SHOW(vnegq_s64(SA64));
    SHOW(vabsq_s8(SA8));
    SHOW(vabsq_s16(SA16));
    SHOW(vmaxq_s8(SA8, SB8));
    SHOW(vminq_u16(A16, B16));
    SHOW(vmaxq_u32(A32, B32));
    SHOW(vminq_s32(SA32, SB32));
    SHOW(vabdq_u8(A8, B8));
    SHOW(vabdq_s16(SA16, SB16));
    SHOW(vabaq_u8(A8, B8, IDX));
    SHOW(vhaddq_u8(A8, B8));
    SHOW(vrhaddq_u8(A8, B8));
    SHOW(vhsubq_s16(SA16, SB16));
    SHOW(vadd_u8(vget_low_u8(A8), vget_high_u8(B8)));
    SHOW(vmul_u16(vget_low_u16(A16), vget_high_u16(B16)));
    SHOW(vandq_u8(A8, B8));
    SHOW(vorrq_u16(A16, B16));
    SHOW(veorq_u32(A32, B32));
    SHOW(vbicq_u64(A64, B64));
    SHOW(vornq_u8(A8, B8));
    SHOW(vmvnq_u16(A16));
}

__attribute__((noinline)) static void float_arithmetic(void) {
    puts("-- floating-point arithmetic");
    SHOW(vaddq_f32(FA, FB));
    SHOW(vsubq_f32(FA, FC));
    SHOW(vmulq_f32(FC, FD));
    SHOW(vdivq_f32(FA, FB));
    SHOW(vdivq_f32(FC, FD));
    SHOW(vsqrtq_f32(vabsq_f32(FC)));
    SHOW(vnegq_f32(FA));
    SHOW(vabdq_f32(FA, FC));
    SHOW(vfmaq_f32(FA, FC, FD));
    SHOW(vfmsq_f32(FA, FC, FD));
    SHOW(vaddq_f64(DA, DB));
    SHOW(vsubq_f64(DA, DC));
    SHOW(vmulq_f64(DC, DB));
    SHOW(vdivq_f64(DA, DB));
    SHOW(vsqrtq_f64(vabsq_f64(DC)));
    SHOW(vfmaq_f64(DA, DB, DB));
    SHOW(vmaxq_f32(FA, FB));
    SHOW(vminq_f32(FA, FB));
    SHOW(vmaxq_f32(FC, FN));
    SHOW(vminq_f32(FC, FN));
    SHOW(vmaxnmq_f32(FC, FN));
    SHOW(vminnmq_f32(FC, FN));
    SHOW(vmaxq_f64(DA, DB));
    SHOW(vaddq_f32(FC, FN));
    SHOW(vrndnq_f32(FC));
    SHOW(vrndnq_f32(FD));
    SHOW(vrndmq_f32(FD));
    SHOW(vrndpq_f32(FD));
    SHOW(vrndq_f32(FC));
    SHOW(vrndaq_f32(FC));
    SHOW(vrndaq_f32(FD));
    SHOW(vrndiq_f32(FC));
    SHOW(vrndxq_f32(FD));
    SHOW(vrndnq_f64(DC));
    SHOW(vrecpeq_f32(FC));
    SHOW(vrsqrteq_f32(vabsq_f32(FC)));
    SHOW(vrecpsq_f32(FC, FD));
    SHOW(vrsqrtsq_f32(FC, FD));
    SHOW(vrecpeq_f64(DB));
    SHOW(vrecpeq_u32(A32));
    SHOW(vrsqrteq_u32(A32));
}

__attribute__((noinline)) static void reductions(void) {
    puts("-- reductions");
    SHOW(vaddvq_u8(A8));
    SHOW(vaddvq_s16(SA16));
    SHOW(vaddvq_u32(A32));
    SHOW(vaddvq_u64(A64));
    SHOW(vaddlvq_u8(A8));
    SHOW(vaddlvq_s16(SA16));
    SHOW(vaddlvq_u32(A32));
    SHOW(vmaxvq_u8(A8));
    SHOW(vminvq_s8(SA8));
    SHOW(vminvq_s16(SA16));
    SHOW(vmaxvq_s32(SA32));
    SHOW(vminvq_u32(A32));
    SHOW(vaddvq_f32(FC));
    SHOW(vaddvq_f64(DA));
    SHOW(vmaxvq_f32(FC));
    SHOW(vminvq_f32(FC));
    SHOW(vmaxnmvq_f32(FN));
    SHOW(vminvq_f32(FN));
    SHOW(vpaddd_u64(A64));
    SHOW(vpaddq_u32(A32, B32));
    SHOW(vpaddq_f32(FA, FC));
    SHOW(vpmaxq_u8(A8, B8));
    SHOW(vpminq_s16(SA16, SB16));
    SHOW(vpaddlq_u8(A8));
    SHOW(vpaddlq_s32(SA32));
    SHOW(vpadalq_s16(SA32, SA16));
}

__attribute__((noinline)) static void compares(void) {
    puts("-- compares and selects");
    SHOW(vceqq_u8(A8, B8));
    SHOW(vcgtq_s8(SA8, SB8));
    SHOW(vcgtq_u8(A8, B8));
    SHOW(vcgeq_u16(A16, B16));
    SHOW(vcltq_s32(SA32, SB32));
    SHOW(vcleq_u32(A32, B32));
    SHOW(vcgtq_u64(A64, B64));
    SHOW(vcgeq_s64(SA64, SB64));
    SHOW(vceqzq_u8(A8));
    SHOW(vcltzq_s16(SA16));
    SHOW(vcgtzq_s32(SA32));
    SHOW(vclezq_s8(SA8));
    SHOW(vtstq_u8(A8, B8));
    SHOW(vceqq_f32(FA, FB));
    SHOW(vcgtq_f32(FA, FB));
    SHOW(vcgeq_f32(FC, FN));
    SHOW(vceqq_f32(FN, FN));
    SHOW(vcltq_f32(FC, FN));
    SHOW(vcagtq_f32(FA, FB));
    SHOW(vcltzq_f32(FA));
    SHOW(vceqzq_f32(FA));
    SHOW(vcgtq_f64(DA, DB));
    SHOW(vbslq_u8(vcgtq_u8(A8, B8), A8, B8));
    SHOW(vbslq_u16(A16, B16, vmvnq_u16(B16)));
    SHOW(vbslq_f32(vcgtq_f32(FA, FB), FA, FB));
    SHOW(vbslq_f64(vcgtq_f64(DA, DB), DA, DB));
}

__attribute__((noinline)) static void tables(void) {
    puts("-- table lookups and permutations");
    uint8x16x2_t two = {{A8, B8}};
    uint8x16x4_t four = {{A8, B8, IDX, vmvnq_u8(A8)}};
    SHOW(vqtbl1q_u8(A8, IDX));
    SHOW(vqtbx1q_u8(B8, A8, IDX));
    SHOW(vqtbl2q_u8(two, IDX));
    SHOW(vqtbx2q_u8(B8, two, IDX));
    SHOW(vqtbl4q_u8(four, IDX));
    SHOW(vtbl1_u8(vget_low_u8(A8), vget_low_u8(IDX)));
    SHOW(vzip1q_u8(A8, B8));
    SHOW(vzip2q_u16(A16, B16));
    SHOW(vuzp1q_u32(A32, B32));
    SHOW(vuzp2q_u8(A8, B8));
    SHOW(vtrn1q_u16(A16, B16));
    SHOW(vtrn2q_u32(A32, B32));
    SHOW(vzip1q_u64(A64, B64));
    SHOW(vextq_u8(A8, B8, 5));
    SHOW(vextq_u32(A32, B32, 3));
    SHOW(vrev64q_u8(A8));
    SHOW(vrev32q_u16(A16));
    SHOW(vrev16q_u8(A8));
    SHOW(vcombine_u8(vget_high_u8(A8), vget_low_u8(B8)));
    SHOW(vdupq_n_u16((uint16_t)scalar32));
    SHOW(vdupq_n_u64(scalar64));
    SHOW(vdupq_laneq_u32(A32, 2));
    SHOW(vdupq_laneq_u8(A8, 13));
    SHOW(vgetq_lane_u16(A16, 5));
    SHOW(vgetq_lane_s8(SA8, 2));
    SHOW((int64_t)vgetq_lane_s8(SA8, 2));
    SHOW((int64_t)vgetq_lane_s32(SA32, 3));
    SHOW(vgetq_lane_u64(A64, 1));
    SHOW(vgetq_lane_f32(FC, 1));
    SHOW(vsetq_lane_u8((uint8_t)scalar32, A8, 7));
    SHOW(vsetq_lane_u32(scalar32, A32, 1));
    SHOW(vsetq_lane_u64(scalar64, A64, 1));
    SHOW(vsetq_lane_f64(f64c[1], DA, 0));
    SHOW(vcopyq_laneq_u32(A32, 1, B32, 2));
    SHOW(vcopyq_laneq_u8(A8, 15, B8, 0));
}

__attribute__((noinline)) static void shifts(void) {
    puts("-- shifts");
    SHOW(vshlq_n_u8(A8, 3));
    SHOW(vshrq_n_u8(A8, 3));
    SHOW(vshrq_n_s16(SA16, 5));
    SHOW(vshlq_n_u64(A64, 33));
    SHOW(vshrq_n_s64(SA64, 63));
    SHOW(vshrq_n_u32(A32, 31));
    SHOW(vrshrq_n_u32(A32, 7));
    SHOW(vrshrq_n_s8(SA8, 1));
    SHOW(vsraq_n_u16(A16, B16, 4));
    SHOW(vrsraq_n_s32(SA32, SB32, 9));
    SHOW(vsliq_n_u32(A32, B32, 12));
    SHOW(vsriq_n_u8(A8, B8, 3));
    SHOW(vshlq_u8(A8, vld1q_s8(sh8)));
    SHOW(vshlq_s8(SA8, vld1q_s8(sh8)));
    SHOW(vshlq_s16(SA16, vld1q_s16(sh16)));
    SHOW(vshlq_u32(A32, vld1q_s32(sh32)));
    SHOW(vshlq_s64(SA64, vld1q_s64(sh64)));
    SHOW(vrshlq_s32(SA32, vld1q_s32(sh32)));
    SHOW(vrshlq_u16(A16, vld1q_s16(sh16)));
    SHOW(vqshlq_s8(SA8, vld1q_s8(sh8)));
    SHOW(vqshlq_u16(A16, vld1q_s16(sh16)));
    SHOW(vqrshlq_s32(SA32, vld1q_s32(sh32)));
    SHOW(vqshlq_n_u16(A16, 5));
    SHOW(vqshlq_n_s32(SA32, 4));
    SHOW(vqshluq_n_s16(SA16, 3));
    SHOW(vshld_n_u64(scalar64, 9));
    SHOW(vshrd_n_s64((int64_t)u64a[0], 17));
}

__attribute__((noinline)) static void widening(void) {
    puts("-- widening and narrowing");
    SHOW(vmovl_u8(vget_low_u8(A8)));
    SHOW(vmovl_s8(vget_low_s8(SA8)));
    SHOW(vmovl_high_s16(SA16));
    SHOW(vmovl_u32(vget_low_u32(A32)));
    SHOW(vshll_n_u8(vget_low_u8(A8), 8));
    SHOW(vshll_n_s16(vget_low_s16(SA16), 3));
    SHOW(vmull_u8(vget_low_u8(A8), vget_low_u8(B8)));
    SHOW(vmull_s16(vget_low_s16(SA16), vget_low_s16(SB16)));
    SHOW(vmull_high_u32(A32, B32));
    SHOW(vmull_high_s8(SA8, SB8));
    SHOW(vmlal_u8(A16, vget_low_u8(A8), vget_low_u8(B8)));
    SHOW(vmlsl_s16(SA32, vget_low_s16(SA16), vget_low_s16(SB16)));
    SHOW(vaddl_u8(vget_low_u8(A8), vget_low_u8(B8)));
    SHOW(vaddl_high_s16(SA16, SB16));
    SHOW(vsubl_u32(vget_low_u32(A32), vget_low_u32(B32)));
    SHOW(vaddw_u8(A16, vget_low_u8(A8)));
    SHOW(vsubw_s16(SA32, vget_low_s16(SA16)));
    SHOW(vabdl_u8(vget_low_u8(A8), vget_low_u8(B8)));
    SHOW(vabal_s16(SA32, vget_low_s16(SA16), vget_low_s16(SB16)));
    SHOW(vmull_p8(vreinterpret_p8_u8(vget_low_u8(A8)), vreinterpret_p8_u8(vget_high_u8(B8))));
    SHOW(vmovn_u16(A16));
    SHOW(vmovn_u64(A64));
    SHOW(vmovn_high_u32(vmovn_u32(B32), A32));
    SHOW(vqmovn_s16(SA16));
    SHOW(vqmovn_u32(A32));
    SHOW(vqmovn_s64(SA64));
    SHOW(vqmovun_s16(SA16));
    SHOW(vshrn_n_u16(A16, 4));
    SHOW(vrshrn_n_u32(A32, 9));
    SHOW(vqshrn_n_s16(SA16, 3));
    SHOW(vqshrn_n_u32(A32, 10));
    SHOW(vqrshrn_n_s32(SA32, 12));
    SHOW(vqshrun_n_s16(SA16, 2));
    SHOW(vqrshrun_n_s32(SA32, 5));
    SHOW(vaddhn_u16(A16, B16));
    SHOW(vraddhn_u32(A32, B32));
    SHOW(vsubhn_u16(A16, B16));
    SHOW(vrsubhn_u32(A32, B32));
}

__attribute__((noinline)) static void saturating(void) {
    puts("-- saturating arithmetic");
    SHOW(vqaddq_u8(A8, B8));
    SHOW(vqaddq_s8(SA8, SB8));
    SHOW(vqsubq_u16(A16, B16));
    SHOW(vqsubq_s16(SA16, SB16));
    SHOW(vqaddq_s32(SA32, SB32));
    SHOW(vqsubq_u32(A32, B32));
    SHOW(vqaddq_u64(A64, B64));
    SHOW(vqaddq_s64(SA64, SB64));
    SHOW(vqsubq_s64(SA64, SB64));
    SHOW(vqdmulhq_s16(SA16, SB16));
    SHOW(vqrdmulhq_s16(SA16, SB16));
    SHOW(vqdmulhq_s32(SA32, SB32));
    SHOW(vqrdmulhq_s32(SA32, SB32));
    SHOW(vqdmull_s16(vget_low_s16(SA16), vget_low_s16(SB16)));
    SHOW(vqdmlal_s16(SA32, vget_low_s16(SA16), vget_low_s16(SB16)));
    SHOW(vqabsq_s8(SA8));
    SHOW(vqabsq_s32(SA32));
    SHOW(vqnegq_s16(SA16));
    SHOW(vqnegq_s64(SA64));
    SHOW(vuqaddq_s8(SA8, B8));
    SHOW(vsqaddq_u8(A8, SB8));
    SHOW(vqaddb_s8((int8_t)u8a[3], (int8_t)u8b[3]));
    SHOW(vqsubh_u16(u16a[3], u16b[3]));
    SHOW(vqadds_s32((int32_t)u32a[1], (int32_t)u32b[1]));
    SHOW(vqdmulhs_s32((int32_t)u32a[0], (int32_t)u32b[0]));
}

__attribute__((noinline)) static void conversions(void) {
    puts("-- conversions");
    SHOW(vcvtq_f32_s32(SA32));
    SHOW(vcvtq_f32_u32(A32));
    SHOW(vcvtq_f64_s64(SA64));
    SHOW(vcvtq_f64_u64(B64));
    SHOW(vcvtq_s32_f32(FA));
    SHOW(vcvtq_s32_f32(FC));
    SHOW(vcvtq_s32_f32(FD));
    SHOW(vcvtq_s32_f32(FN));
    SHOW(vcvtq_u32_f32(FC));
    SHOW(vcvtq_u32_f32(FN));
    SHOW(vcvtnq_s32_f32(FC));
    SHOW(vcvtnq_s32_f32(FD));
    SHOW(vcvtaq_s32_f32(FC));
    SHOW(vcvtaq_s32_f32(FD));
    SHOW(vcvtmq_s32_f32(FD));
    SHOW(vcvtpq_s32_f32(FD));
    SHOW(vcvtpq_u32_f32(FD));
    SHOW(vcvtq_s64_f64(DA));
    SHOW(vcvtq_s64_f64(DC));
    SHOW(vcvtq_u64_f64(DC));
    SHOW(vcvtnq_s64_f64(DC));
    SHOW(vcvtq_n_f32_s32(SA32, 8));
    SHOW(vcvtq_n_f32_u32(A32, 31));
    SHOW(vcvtq_n_s32_f32(FC, 8));
    SHOW(vcvtq_n_u32_f32(FD, 4));
    SHOW(vcvt_f64_f32(vget_low_f32(FC)));
    SHOW(vcvt_high_f64_f32(FC));
    SHOW(vcvt_f32_f64(DC));
    SHOW(vcvt_f32_f64(DB));
    SHOW(vcvt_f16_f32(FC));
    SHOW(vcvt_f16_f32(FD));
    SHOW(vcvt_f32_f16(vcvt_f16_f32(FD)));
    SHOW(vcvts_s32_f32(f32c[1]));
    SHOW(vcvtd_u64_f64(f64b[0]));
    SHOW(vcvtd_f64_s64((int64_t)u64b[1]));
}

__attribute__((noinline)) static void bits(void) {
    puts("-- bit counts");
    SHOW(vcntq_u8(A8));
    SHOW(vcntq_u8(B8));
    SHOW(vrbitq_u8(A8));
    SHOW(vclzq_u8(A8));
    SHOW(vclzq_u16(A16));
    SHOW(vclzq_s32(SA32));
    SHOW(vclsq_s8(SA8));
    SHOW(vclsq_s32(SA32));
    SHOW(vaddlvq_u8(vcntq_u8(vreinterpretq_u8_u64(A64))));
}

// --- loads and stores ---

uint8_t mem8[80];
uint16_t mem16[40];
float memf[16];

__attribute__((noinline)) static void loads_and_stores(void) {
    puts("-- loads and stores");
    for (int i = 0; i < 80; i++) mem8[i] = (uint8_t)(i * 7 + 3);
    for (int i = 0; i < 40; i++) mem16[i] = (uint16_t)(i * 1001 + 17);
    for (int i = 0; i < 16; i++) memf[i] = (float)i * 0.25f - 1.0f;

    SHOW(vld1q_u8(mem8 + 1));
    SHOW(vld1q_u16(mem16 + 3));
    SHOW(vld1_u8(mem8 + 5));
    SHOW(vld1_u64(u64a + 1));
    SHOW(vld1q_dup_u16(mem16 + 7));
    SHOW(vld1q_dup_u8(mem8 + 9));
    SHOW(vld1q_dup_f32(memf + 3));
    SHOW(vld1q_lane_u32(u32b + 2, A32, 1));
    SHOW(vld1q_lane_u8(mem8 + 11, A8, 14));
    SHOW(vld2q_u8(mem8 + 2));
    SHOW(vld2q_u16(mem16 + 1));
    SHOW(vld2q_f32(memf + 1));
    SHOW(vld3q_u8(mem8 + 3));
    SHOW(vld3q_u16(mem16));
    SHOW(vld4q_u8(mem8 + 4));
    SHOW(vld4q_u32((const uint32_t *)(const void *)mem16));
    SHOW(vld2q_dup_u8(mem8 + 20));
    SHOW(vld2_u8(mem8 + 30));

    uint8_t out8[80];
    uint16_t out16[40];
    float outf[16];
    memset(out8, 0xee, sizeof out8);
    memset(out16, 0xee, sizeof out16);
    memset(outf, 0, sizeof outf);
    vst1q_u8(out8 + 1, A8);
    vst1q_lane_u8(out8 + 18, B8, 9);
    vst1_u8(out8 + 20, vget_high_u8(B8));
    // Two streams swapped, then interleaved again.
    uint8x16x2_t pairs = vld2q_u8(mem8 + 2);
    uint8x16x2_t swapped = {{pairs.val[1], vaddq_u8(pairs.val[0], A8)}};
    vst2q_u8(out8 + 30, swapped);
    show("vst1q_u8, vst1q_lane_u8, vst1_u8, vst2q_u8", out8, sizeof out8);

    uint8x16x3_t three = vld3q_u8(mem8 + 3);
    uint8x16x3_t rotated = {{three.val[2], three.val[0], three.val[1]}};
    memset(out8, 0xee, sizeof out8);
    vst3q_u8(out8 + 5, rotated);
    show("vst3q_u8", out8, sizeof out8);

    uint8x16x4_t quad = vld4q_u8(mem8 + 4);
    uint8x16x4_t reversed = {{quad.val[3], quad.val[2], quad.val[1], quad.val[0]}};
    memset(out8, 0xee, sizeof out8);
    vst4q_u8(out8 + 7, reversed);
    show("vst4q_u8", out8, sizeof out8);

    uint16x8x2_t pairs16 = vld2q_u16(mem16 + 1);
    vst2q_u16(out16 + 2, pairs16);
    vst1q_lane_u16(out16 + 30, A16, 5);
    vst1q_u16(out16 + 31, B16);
    show("vst2q_u16, vst1q_lane_u16, vst1q_u16", out16, sizeof out16);

    float32x4x2_t pairsf = vld2q_f32(memf + 1);
    float32x4x2_t scaled = {{vmulq_f32(pairsf.val[0], FB), pairsf.val[1]}};
    vst2q_f32(outf + 3, scaled);
    vst1q_lane_f32(outf + 15, FC, 3);
    show("vst2q_f32, vst1q_lane_f32", outf, sizeof outf);
}

// --- the CRC32 instructions ---

// One bit at a time. The instructions invert nothing, before or after.
static uint32_t crc_bitwise(uint32_t crc, const uint8_t *p, size_t n, uint32_t poly) {
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (poly & (0U - (crc & 1)));
    }
    return crc;
}

uint8_t crc_input[61];

__attribute__((noinline)) static void crc(void) {
    puts("-- crc32");
#ifdef __linux__
    if (!(getauxval(AT_HWCAP) & HWCAP_CRC32)) {
        puts("the processor has no CRC32 instructions");
        return;
    }
#endif
    for (size_t i = 0; i < sizeof crc_input; i++) crc_input[i] = (uint8_t)(i * 37 + 11);
    uint32_t a = 0xffffffff, c = 0xffffffff;
    const uint8_t *p = crc_input;
    size_t n = sizeof crc_input;
    // 61 bytes: seven doublewords, a word and a byte, then the halfword of the first two again.
    for (; n >= 8; n -= 8, p += 8) {
        uint64_t v;
        memcpy(&v, p, 8);
        a = __crc32d(a, v);
        c = __crc32cd(c, v);
    }
    for (; n >= 4; n -= 4, p += 4) {
        uint32_t v;
        memcpy(&v, p, 4);
        a = __crc32w(a, v);
        c = __crc32cw(c, v);
    }
    for (; n >= 1; n -= 1, p += 1) {
        a = __crc32b(a, *p);
        c = __crc32cb(c, *p);
    }
    uint16_t h;
    memcpy(&h, crc_input, 2);
    a = __crc32h(a, h);
    c = __crc32ch(c, h);
    uint32_t a2 = crc_bitwise(crc_bitwise(0xffffffff, crc_input, sizeof crc_input, 0xedb88320), crc_input, 2, 0xedb88320);
    uint32_t c2 = crc_bitwise(crc_bitwise(0xffffffff, crc_input, sizeof crc_input, 0x82f63b78), crc_input, 2, 0x82f63b78);
    printf("crc32 %08x, crc32c %08x, as one bit at a time gives: %d\n", a, c, a == a2 && c == c2);
}

// --- loops the compiler vectorizes ---

#define N 1003

uint64_t seed = 0x243f6a8885a308d3;

static uint32_t next(void) {
    seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
    return (uint32_t)(seed >> 33);
}

static uint8_t bytes_a[N], bytes_b[N], bytes_out[N];
static int16_t words_a[N], words_b[N], words_out[N];
static int32_t ints_a[N], ints_b[N], ints_out[N];
static uint32_t uints_a[N], uints_b[N], uints_out[N];
static uint64_t longs_a[N], longs_out[N];
static float floats_a[N], floats_b[N], floats_out[N];
static double doubles_a[N], doubles_out[N];

static uint64_t hash(const void *data, size_t len) {
    const volatile unsigned char *p = data;
    uint64_t h = 0xcbf29ce484222325;
    for (size_t i = 0; i < len; i++) h = (h ^ p[i]) * 0x100000001b3;
    return h;
}

#define LOOP __attribute__((noinline)) static

LOOP uint32_t sum_bytes(const uint8_t *a, int n) {
    uint32_t sum = 0;
    for (int i = 0; i < n; i++) sum += a[i];
    return sum;
}

LOOP uint32_t dot_words(const int16_t *a, const int16_t *b, int n) {
    uint32_t sum = 0;
    for (int i = 0; i < n; i++) sum += (uint32_t)(a[i] * b[i]);
    return sum;
}

LOOP void saxpy(float *out, const float *x, const float *y, float a, int n) {
    for (int i = 0; i < n; i++) out[i] = a * x[i] + y[i];
}

LOOP void lengths(float *out, const float *x, const float *y, int n) {
    for (int i = 0; i < n; i++) out[i] = __builtin_sqrtf(x[i] * x[i] + y[i] * y[i]);
}

LOOP int32_t max_int(const int32_t *a, int n) {
    int32_t best = a[0];
    for (int i = 1; i < n; i++) best = a[i] > best ? a[i] : best;
    return best;
}

LOOP int32_t min_int(const int32_t *a, int n) {
    int32_t best = a[0];
    for (int i = 1; i < n; i++) best = a[i] < best ? a[i] : best;
    return best;
}

LOOP uint32_t count_equal(const uint8_t *a, uint8_t key, int n) {
    uint32_t count = 0;
    for (int i = 0; i < n; i++) count += a[i] == key;
    return count;
}

LOOP uint32_t sum_abs_diff(const uint8_t *a, const uint8_t *b, int n) {
    uint32_t sum = 0;
    for (int i = 0; i < n; i++) sum += (uint32_t)(a[i] > b[i] ? a[i] - b[i] : b[i] - a[i]);
    return sum;
}

LOOP void clamp_words(int16_t *out, const int16_t *a, int16_t lo, int16_t hi, int n) {
    for (int i = 0; i < n; i++) out[i] = a[i] < lo ? lo : a[i] > hi ? hi : a[i];
}

LOOP void select_ints(int32_t *out, const int32_t *a, const int32_t *b, int n) {
    for (int i = 0; i < n; i++) out[i] = a[i] > b[i] ? a[i] : (int32_t)(0U - (uint32_t)b[i]);
}

LOOP uint64_t count_bits(const uint64_t *a, int n) {
    uint64_t sum = 0;
    for (int i = 0; i < n; i++) sum += (uint64_t)__builtin_popcountll(a[i]);
    return sum;
}

LOOP void reverse_bytes(uint8_t *out, const uint8_t *a, int n) {
    for (int i = 0; i < n; i++) out[i] = a[n - 1 - i];
}

LOOP void widening_products(uint64_t *out, const uint32_t *a, const uint32_t *b, int n) {
    for (int i = 0; i < n; i++) out[i] = (uint64_t)a[i] * b[i];
}

LOOP void scale_doubles(double *out, const double *a, int n) {
    for (int i = 0; i < n; i++) out[i] = a[i] * 1.5 + 2.0;
}

LOOP double sum_doubles(const double *a, int n) {
    double sum = 0;
    for (int i = 0; i < n; i++) sum += a[i];
    return sum;
}

LOOP void floats_to_ints(int32_t *out, const float *a, int n) {
    for (int i = 0; i < n; i++) out[i] = (int32_t)a[i];
}

LOOP void ints_to_floats(float *out, const int32_t *a, int n) {
    for (int i = 0; i < n; i++) out[i] = (float)a[i];
}

LOOP void mix_uints(uint32_t *out, const uint32_t *a, const uint32_t *b, int n) {
    for (int i = 0; i < n; i++) out[i] = ((a[i] << 3) ^ (a[i] >> 5)) + b[i] * 2654435761U;
}

LOOP void add_saturating(uint8_t *out, const uint8_t *a, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) {
        unsigned sum = (unsigned)a[i] + b[i];
        out[i] = (uint8_t)(sum > 255 ? 255 : sum);
    }
}

LOOP void average(uint8_t *out, const uint8_t *a, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) out[i] = (uint8_t)((a[i] + b[i] + 1) >> 1);
}

LOOP void narrow_words(uint8_t *out, const int16_t *a, int n) {
    for (int i = 0; i < n; i++) out[i] = (uint8_t)(a[i] >> 4);
}

LOOP void widen_bytes(int32_t *out, const uint8_t *a, const int16_t *b, int n) {
    for (int i = 0; i < n; i++) out[i] = (int32_t)a[i] * 3 - b[i];
}

__attribute__((noinline)) static void loops(void) {
    puts("-- loops");
    for (int i = 0; i < N; i++) {
        bytes_a[i] = (uint8_t)next();
        bytes_b[i] = (uint8_t)next();
        words_a[i] = (int16_t)next();
        words_b[i] = (int16_t)next();
        ints_a[i] = (int32_t)(next() << 1 ^ next());
        ints_b[i] = (int32_t)(next() << 1 ^ next());
        uints_a[i] = next() << 1 ^ next();
        uints_b[i] = next() << 1 ^ next();
        longs_a[i] = (uint64_t)next() << 40 ^ (uint64_t)next() << 13 ^ next();
        // Multiples of an eighth, so that every sum and product below is exact.
        floats_a[i] = (float)((int)(next() % 2001) - 1000) / 8.0f;
        floats_b[i] = (float)((int)(next() % 2001) - 1000) / 8.0f;
        doubles_a[i] = (double)floats_a[i] * 3.0;
    }
    printf("sum of bytes %u\n", sum_bytes(bytes_a, N));
    printf("dot product of words %u\n", dot_words(words_a, words_b, N));
    saxpy(floats_out, floats_a, floats_b, 1.5f, N);
    printf("a*x+y %016llx\n", (unsigned long long)hash(floats_out, sizeof floats_out));
    lengths(floats_out, floats_a, floats_b, N);
    printf("square roots %016llx\n", (unsigned long long)hash(floats_out, sizeof floats_out));
    printf("largest and smallest %d %d\n", max_int(ints_a, N), min_int(ints_a, N));
    printf("bytes equal to the first %u\n", count_equal(bytes_a, bytes_a[0], N));
    printf("sum of absolute differences %u\n", sum_abs_diff(bytes_a, bytes_b, N));
    clamp_words(words_out, words_a, -1000, 2000, N);
    printf("clamped %016llx\n", (unsigned long long)hash(words_out, sizeof words_out));
    select_ints(ints_out, ints_a, ints_b, N);
    printf("selected %016llx\n", (unsigned long long)hash(ints_out, sizeof ints_out));
    printf("bits set %llu\n", (unsigned long long)count_bits(longs_a, N));
    reverse_bytes(bytes_out, bytes_a, N);
    printf("reversed %016llx\n", (unsigned long long)hash(bytes_out, sizeof bytes_out));
    widening_products(longs_out, uints_a, uints_b, N);
    printf("widening products %016llx\n", (unsigned long long)hash(longs_out, sizeof longs_out));
    scale_doubles(doubles_out, doubles_a, N);
    printf("scaled doubles %016llx, sum %.3f\n", (unsigned long long)hash(doubles_out, sizeof doubles_out),
           sum_doubles(doubles_a, N));
    floats_to_ints(ints_out, floats_a, N);
    printf("floats to ints %016llx\n", (unsigned long long)hash(ints_out, sizeof ints_out));
    ints_to_floats(floats_out, ints_a, N);
    printf("ints to floats %016llx\n", (unsigned long long)hash(floats_out, sizeof floats_out));
    mix_uints(uints_out, uints_a, uints_b, N);
    printf("shifted and multiplied %016llx\n", (unsigned long long)hash(uints_out, sizeof uints_out));
    add_saturating(bytes_out, bytes_a, bytes_b, N);
    printf("saturating sums %016llx\n", (unsigned long long)hash(bytes_out, sizeof bytes_out));
    average(bytes_out, bytes_a, bytes_b, N);
    printf("averages %016llx\n", (unsigned long long)hash(bytes_out, sizeof bytes_out));
    narrow_words(bytes_out, words_a, N);
    printf("narrowed %016llx\n", (unsigned long long)hash(bytes_out, sizeof bytes_out));
    widen_bytes(ints_out, bytes_a, words_a, N);
    printf("widened %016llx\n", (unsigned long long)hash(ints_out, sizeof ints_out));

    // libc's own: copies and fills of odd lengths at odd offsets, a search, a comparison.
    memset(bytes_out, 0x5a, N);
    memcpy(bytes_out + 3, bytes_a + 1, 517);
    memmove(bytes_out + 100, bytes_out + 90, 333);
    memset(bytes_out + 700, 0, 129);
    bytes_out[900] = 0;
    printf("libc %016llx, strlen %zu, memchr %d, memcmp %d\n", (unsigned long long)hash(bytes_out, N),
           strlen((const char *)bytes_out + 830), (uint8_t *)memchr(bytes_a, bytes_a[777], N) - bytes_a <= 777,
           memcmp(bytes_out + 3, bytes_a + 1, 97));
}

// --- the vector registers across a signal handler, a fork and threads ---

struct state {
    uint32_t acc[4];
    uint64_t x[2];
    double f[2];
};

// One step in vector registers: a multiply and add, a shift register, a floating-point sum.
#define STEP_VECTORS()                                                                             \
    do {                                                                                           \
        acc = vmlaq_u32(step, acc, k);                                                             \
        x = veorq_u64(x, vshlq_n_u64(x, 13));                                                      \
        x = veorq_u64(x, vshrq_n_u64(x, 7));                                                       \
        x = veorq_u64(x, vshlq_n_u64(x, 17));                                                      \
        f = vaddq_f64(f, half);                                                                    \
    } while (0)

#define LOAD_VECTORS(salt)                                                                         \
    uint32x4_t acc = vaddq_u32(vld1q_u32(u32a), vdupq_n_u32((uint32_t)(salt)));                    \
    uint32x4_t step = vld1q_u32(u32b), k = vdupq_n_u32(31);                                        \
    uint64x2_t x = vld1q_u64(u64b);                                                                \
    float64x2_t f = vdupq_n_f64(0.0), half = vld1q_f64(f64a)

#define STORE_VECTORS(out)                                                                         \
    do {                                                                                           \
        vst1q_u32((out)->acc, acc);                                                                \
        vst1q_u64((out)->x, x);                                                                    \
        vst1q_f64((out)->f, f);                                                                    \
    } while (0)

// The same steps, one lane at a time.
__attribute__((noinline)) static int same_after(const struct state *got, long salt, uint64_t steps) {
    struct state want;
    for (int j = 0; j < 4; j++) want.acc[j] = u32a[j] + (uint32_t)salt;
    for (int j = 0; j < 2; j++) {
        want.x[j] = u64b[j];
        want.f[j] = 0.0;
    }
    for (uint64_t i = 0; i < steps; i++) {
        for (int j = 0; j < 4; j++) want.acc[j] = want.acc[j] * 31 + u32b[j];
        for (int j = 0; j < 2; j++) {
            want.x[j] ^= want.x[j] << 13;
            want.x[j] ^= want.x[j] >> 7;
            want.x[j] ^= want.x[j] << 17;
            want.f[j] += f64a[j];
        }
    }
    return !memcmp(got, &want, sizeof want);
}

static void nap(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static volatile sig_atomic_t stop;

// Writes every vector register.
static void clobber(int sig) {
    (void)sig;
    __asm__ volatile("movi v0.16b, #0xa5\n movi v1.16b, #0xa5\n movi v2.16b, #0xa5\n movi v3.16b, #0xa5\n"
                     "movi v4.16b, #0xa5\n movi v5.16b, #0xa5\n movi v6.16b, #0xa5\n movi v7.16b, #0xa5\n"
                     "movi v8.16b, #0xa5\n movi v9.16b, #0xa5\n movi v10.16b, #0xa5\n movi v11.16b, #0xa5\n"
                     "movi v12.16b, #0xa5\n movi v13.16b, #0xa5\n movi v14.16b, #0xa5\n movi v15.16b, #0xa5\n"
                     "movi v16.16b, #0xa5\n movi v17.16b, #0xa5\n movi v18.16b, #0xa5\n movi v19.16b, #0xa5\n"
                     "movi v20.16b, #0xa5\n movi v21.16b, #0xa5\n movi v22.16b, #0xa5\n movi v23.16b, #0xa5\n"
                     "movi v24.16b, #0xa5\n movi v25.16b, #0xa5\n movi v26.16b, #0xa5\n movi v27.16b, #0xa5\n"
                     "movi v28.16b, #0xa5\n movi v29.16b, #0xa5\n movi v30.16b, #0xa5\n movi v31.16b, #0xa5\n"
                     :
                     :
                     : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14",
                       "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
                       "v28", "v29", "v30", "v31");
    stop = 1;
}

// Steps until a handler sets `stop`. The loop makes no call, so the handler interrupts it
// with the vectors in registers.
__attribute__((noinline)) static uint64_t step_until_stopped(struct state *out) {
    LOAD_VECTORS(1);
    uint64_t steps = 0;
    while (!stop) {
        steps++;
        STEP_VECTORS();
    }
    STORE_VECTORS(out);
    return steps;
}

static void across_a_handler(void) {
    struct sigaction sa;
    struct state got;
    int status;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = clobber;
    sigaction(SIGUSR1, &sa, 0);
    fflush(stdout);
    pid_t parent = getpid(), child = fork();
    if (child == 0) {
        nap(50);
        kill(parent, SIGUSR1);
        _exit(0);
    }
    uint64_t steps = step_until_stopped(&got);
    while (waitpid(child, &status, 0) == -1 && errno == EINTR) {}
    printf("a handler interrupted the loop: %d\n", steps > 0);
    printf("the vector registers survived it: %d\n", same_after(&got, 1, steps));
}

#ifdef __linux__
// fork_with_vectors(in, out) -> what `clone` returned. Loads eight vector registers from
// `in`, makes a process with a raw `clone`, and stores the registers to `out`, in the
// parent and in the child: the child starts with every register its parent had.
long fork_with_vectors(const uint8_t *in, uint8_t *out);
__asm__(".text\n"
        ".globl fork_with_vectors\n"
        ".type fork_with_vectors, %function\n"
        "fork_with_vectors:\n"
        "  ldp q0, q1, [x0]\n"
        "  ldp q2, q7, [x0, #32]\n"
        "  ldp q16, q17, [x0, #64]\n"
        "  ldp q30, q31, [x0, #96]\n"
        "  mov x9, x1\n"
        "  mov x0, #17\n" // SIGCHLD
        "  mov x1, #0\n"
        "  mov x2, #0\n"
        "  mov x3, #0\n"
        "  mov x4, #0\n"
        "  mov x8, #220\n" // clone
        "  svc #0\n"
        "  stp q0, q1, [x9]\n"
        "  stp q2, q7, [x9, #32]\n"
        "  stp q16, q17, [x9, #64]\n"
        "  stp q30, q31, [x9, #96]\n"
        "  ret\n"
        ".size fork_with_vectors, .-fork_with_vectors\n");
#else
// Elsewhere the registers are only as live as the compiler leaves them across the call.
static long fork_with_vectors(const uint8_t *in, uint8_t *out) {
    uint8x16_t v[8];
    for (int i = 0; i < 8; i++) v[i] = vld1q_u8(in + 16 * i);
    long pid = fork();
    for (int i = 0; i < 8; i++) vst1q_u8(out + 16 * i, v[i]);
    return pid;
}
#endif

uint8_t fork_in[128], fork_out[128];

static void across_a_fork(void) {
    int status = 0;
    for (int i = 0; i < 128; i++) fork_in[i] = (uint8_t)(i * 5 + 1);
    fflush(stdout);
    long pid = fork_with_vectors(fork_in, fork_out);
    if (pid == 0) _exit(memcmp(fork_in, fork_out, sizeof fork_in) ? 1 : 33);
    while (waitpid((pid_t)pid, &status, 0) == -1 && errno == EINTR) {}
    printf("fork: the parent kept its vector registers: %d\n", pid > 0 && !memcmp(fork_in, fork_out, sizeof fork_in));
    printf("fork: the child had them too: %d\n", WIFEXITED(status) && WEXITSTATUS(status) == 33);
}

static volatile long progress[2];
static volatile int seen_enough[2];
static atomic_int running;
static struct state thread_state[2];
static uint64_t thread_steps[2];
static long thread_seen[2];

// Steps until each of the two threads has seen the other's count move three times. Where the
// two share a processor, the other ran while this one was stopped in the loop, which makes no
// call.
static void *step_in_turns(void *arg) {
    long me = (long)arg, other = 1 - me;
    LOAD_VECTORS(me + 2);
    long last = progress[other], seen = 0;
    uint64_t steps = 0;
    atomic_fetch_add(&running, 1);
    while (atomic_load(&running) < 2) sched_yield();
    while (steps < 4000000000UL && !(seen_enough[me] && seen_enough[other])) {
        long now = progress[other];
        progress[me] = progress[me] + 1;
        steps++;
        STEP_VECTORS();
        if (now != last) {
            last = now;
            if (++seen == 3) seen_enough[me] = 1;
        }
    }
    STORE_VECTORS(&thread_state[me]);
    thread_steps[me] = steps;
    thread_seen[me] = seen;
    return 0;
}

static void across_threads(void) {
    pthread_t t[2];
    for (long i = 0; i < 2; i++) pthread_create(&t[i], 0, step_in_turns, (void *)i);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    printf("two threads took turns in a vector loop: %d\n", thread_seen[0] >= 3 && thread_seen[1] >= 3);
    printf("each kept its vector registers: %d\n",
           same_after(&thread_state[0], 2, thread_steps[0]) && same_after(&thread_state[1], 3, thread_steps[1]));
}

int main(void) {
    integer_arithmetic();
    float_arithmetic();
    reductions();
    compares();
    tables();
    shifts();
    widening();
    saturating();
    conversions();
    bits();
    loads_and_stores();
    crc();
    loops();
    puts("-- processes, signals and threads");
    across_a_handler();
    across_a_fork();
    across_threads();
    puts("done");
    return 0;
}
