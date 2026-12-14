// The trampoline between the C driver and a test stub (arm64 macOS).
//
//   void a64_run(struct state *state, const void *stub);
//
// Loads x0..x15, x19..x28, NZCV and v0..v31 from `state`, sets FPCR to "default NaN, round
// to nearest" and clears the exclusive monitor, jumps to the stub, and stores the same
// registers back when the stub jumps to x17. A stub is the instruction words under test
// followed by `br x17`.
//
// x16, x17, x18, x29, x30 and sp belong to the trampoline: a test must not use them. The
// state pointer and the caller's FPCR wait on the stack, which the test leaves alone.
//
// struct state { uint64_t x[31]; uint64_t nzcv; uint8_t v[32][16]; }

#define X_OFF    0
#define NZCV_OFF 248
#define V_OFF    256
#define FRAME    192

    .text
    .globl _a64_run
    .p2align 2
_a64_run:
    sub sp, sp, #FRAME
    stp x29, x30, [sp, #0]
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]
    mrs x9, fpcr
    stp x0, x9, [sp, #160]
    mov x29, sp
    mov x16, x1
    mov x17, x0

    // FPCR.DN (bit 25) and nothing else: every other field at its reset value.
    mov x9, #0x02000000
    msr fpcr, x9
    msr fpsr, xzr
    ldr x9, [x17, #NZCV_OFF]
    msr nzcv, x9

    ldp q0, q1, [x17, #V_OFF + 0]
    ldp q2, q3, [x17, #V_OFF + 32]
    ldp q4, q5, [x17, #V_OFF + 64]
    ldp q6, q7, [x17, #V_OFF + 96]
    ldp q8, q9, [x17, #V_OFF + 128]
    ldp q10, q11, [x17, #V_OFF + 160]
    ldp q12, q13, [x17, #V_OFF + 192]
    ldp q14, q15, [x17, #V_OFF + 224]
    ldp q16, q17, [x17, #V_OFF + 256]
    ldp q18, q19, [x17, #V_OFF + 288]
    ldp q20, q21, [x17, #V_OFF + 320]
    ldp q22, q23, [x17, #V_OFF + 352]
    ldp q24, q25, [x17, #V_OFF + 384]
    ldp q26, q27, [x17, #V_OFF + 416]
    ldp q28, q29, [x17, #V_OFF + 448]
    ldp q30, q31, [x17, #V_OFF + 480]

    ldp x0, x1, [x17, #X_OFF + 0]
    ldp x2, x3, [x17, #X_OFF + 16]
    ldp x4, x5, [x17, #X_OFF + 32]
    ldp x6, x7, [x17, #X_OFF + 48]
    ldp x8, x9, [x17, #X_OFF + 64]
    ldp x10, x11, [x17, #X_OFF + 80]
    ldp x12, x13, [x17, #X_OFF + 96]
    ldp x14, x15, [x17, #X_OFF + 112]
    ldp x19, x20, [x17, #X_OFF + 152]
    ldp x21, x22, [x17, #X_OFF + 168]
    ldp x23, x24, [x17, #X_OFF + 184]
    ldp x25, x26, [x17, #X_OFF + 200]
    ldp x27, x28, [x17, #X_OFF + 216]

    clrex
    adr x17, Lback
    br x16

    .p2align 2
Lback:
    ldr x16, [sp, #160]
    stp x0, x1, [x16, #X_OFF + 0]
    stp x2, x3, [x16, #X_OFF + 16]
    stp x4, x5, [x16, #X_OFF + 32]
    stp x6, x7, [x16, #X_OFF + 48]
    stp x8, x9, [x16, #X_OFF + 64]
    stp x10, x11, [x16, #X_OFF + 80]
    stp x12, x13, [x16, #X_OFF + 96]
    stp x14, x15, [x16, #X_OFF + 112]
    stp x19, x20, [x16, #X_OFF + 152]
    stp x21, x22, [x16, #X_OFF + 168]
    stp x23, x24, [x16, #X_OFF + 184]
    stp x25, x26, [x16, #X_OFF + 200]
    stp x27, x28, [x16, #X_OFF + 216]
    mrs x9, nzcv
    str x9, [x16, #NZCV_OFF]

    stp q0, q1, [x16, #V_OFF + 0]
    stp q2, q3, [x16, #V_OFF + 32]
    stp q4, q5, [x16, #V_OFF + 64]
    stp q6, q7, [x16, #V_OFF + 96]
    stp q8, q9, [x16, #V_OFF + 128]
    stp q10, q11, [x16, #V_OFF + 160]
    stp q12, q13, [x16, #V_OFF + 192]
    stp q14, q15, [x16, #V_OFF + 224]
    stp q16, q17, [x16, #V_OFF + 256]
    stp q18, q19, [x16, #V_OFF + 288]
    stp q20, q21, [x16, #V_OFF + 320]
    stp q22, q23, [x16, #V_OFF + 352]
    stp q24, q25, [x16, #V_OFF + 384]
    stp q26, q27, [x16, #V_OFF + 416]
    stp q28, q29, [x16, #V_OFF + 448]
    stp q30, q31, [x16, #V_OFF + 480]

    ldr x9, [sp, #168]
    msr fpcr, x9
    ldp x29, x30, [sp, #0]
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp d8, d9, [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    add sp, sp, #FRAME
    ret
