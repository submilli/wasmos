/* Minimal user-mode environment for upstream riscv-tests (arch-plan.md M4-05).
 *
 * Each test ends with Linux SYS_exit (93): 0 on pass, and TESTNUM on failure
 * (clamped to 1 if TESTNUM is 0 or a multiple of 256 so a failure never looks
 * like a 0 exit status under the kernel).
 */
#ifndef _ENV_WASMOS_RISCV_TEST_H
#define _ENV_WASMOS_RISCV_TEST_H

#define TESTNUM gp

#define RVTEST_RV64U
#define RVTEST_RV64UF

#define RVTEST_CODE_BEGIN \
    .section .text.init; \
    .align 6; \
    .globl _start; \
_start:

#define RVTEST_CODE_END

#define RVTEST_PASS \
    li a0, 0; \
    li a7, 93; \
    ecall;

#define RVTEST_FAIL \
    mv a0, TESTNUM; \
    andi t0, a0, 0xff; \
    bnez t0, 1f; \
    li a0, 1; \
1:  li a7, 93; \
    ecall;

#define RVTEST_DATA_BEGIN \
    .align 4;

#define RVTEST_DATA_END

#endif
