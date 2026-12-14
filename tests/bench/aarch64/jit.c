// Generated code in the AArch64 benchmark (`tests/bench/aarch64_exe.py`): a program that
// writes AArch64 instructions into executable memory and runs them, as a JavaScript engine
// does. Under the kernel that code runs on the interpreter and, once hot, as translated
// regions (`docs/arch.md` section 8.16). Dynamically linked, as such programs are, and a
// translated process has generated code only then.
//
//     jit publish | steady [INSTRUCTIONS] | branches [CALLS]
//
// Each case prints one line, `case=<name> ns=<time> n=<count> check=<value>` and, where the
// kernel counts them (`/proc/self/dyncall`, `docs/abi.md` section 12.7), `regions=` and
// `translate_us=`: the regions the case had translated and the time that took.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    RET = 0xd65f03c0,
    SUBS_X0_1 = 0xf1000400,   // subs x0, x0, #1
    SUBS_X10_1 = 0xf100054a,  // subs x10, x10, #1
    MOV_X0_X1 = 0xaa0103e0,
    MOV_X10_X0 = 0xaa0003ea,
    MOV_X9_X1 = 0xaa0103e9,
    MOV_X0_0 = 0xd2800000,
    ADD_X0_1 = 0x91000400,    // add x0, x0, #1
    BLR_X9 = 0xd63f0120,
    BR_X9 = 0xd61f0120,
    PUSH = 0xa9bf7bfd,        // stp x29, x30, [sp, #-16]!
    POP = 0xa8c17bfd,         // ldp x29, x30, [sp], #16
};

static uint32_t b_ne(long insts) { return 0x54000001u | ((uint32_t)insts & 0x7ffff) << 5; }
static uint32_t b(long insts) { return 0x14000000u | ((uint32_t)insts & 0x3ffffff); }
static uint32_t bl(long insts) { return 0x94000000u | ((uint32_t)insts & 0x3ffffff); }
// add x1, x1, #imm
static uint32_t add_x1(uint32_t imm) { return 0x91000021u | (imm & 0xfff) << 10; }
// eor x1, x1, x1, lsl #amount
static uint32_t eor_x1(uint32_t amount) { return 0xca010021u | (amount & 63) << 10; }

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

struct counts { long regions, translate_us; };

static struct counts counts(void) {
    struct counts c = {0, 0};
    char text[128];
    FILE *file = fopen("/proc/self/dyncall", "r");
    if (!file) return c;
    while (fgets(text, sizeof text, file)) {
        sscanf(text, "regions %ld", &c.regions);
        sscanf(text, "translate_us %ld", &c.translate_us);
    }
    fclose(file);
    return c;
}

static void report(const char *name, uint64_t ns, uint64_t n, uint64_t check, struct counts before) {
    struct counts after = counts();
    printf("case=%s ns=%llu n=%llu check=%llu regions=%ld translate_us=%ld\n", name, (unsigned long long)ns,
           (unsigned long long)n, (unsigned long long)check, after.regions - before.regions,
           after.translate_us - before.translate_us);
    fflush(stdout);
}

static uint32_t *code;
static const size_t CODE_BYTES = 8 << 20;

static void flush(uint32_t *from, uint32_t *to) { __builtin___clear_cache((char *)from, (char *)to); }

// `long f(long n, long x)`: a loop of `body + 2` instructions that runs `n` times, the body
// arithmetic on one register. `salt` makes the code of one loop differ from another's.
static uint32_t *emit_loop(uint32_t *at, int body, uint32_t salt) {
    uint32_t *top = at;
    for (int i = 0; i < body; i++) *at++ = i % 2 ? eor_x1(1 + (salt + i) % 31) : add_x1(1 + (salt * 7 + i) % 4095);
    *at++ = SUBS_X0_1;
    *at = b_ne(top - at);
    at++;
    *at++ = MOV_X0_X1;
    *at++ = RET;
    flush(top, at);
    return at;
}

typedef long (*loop_fn)(long, long);

// What it costs to have a loop translated, by its length: many loops of each length, each
// one different code, each run past the point where the host translates it. The host counts
// the instructions a block ran, a block is 32 instructions at most, and the default threshold
// is 100,000: every block of a loop runs twice that here. Then a
// child process runs the same loops: the host kept what it compiled for the parent, so what
// the child waits for is the rest, a compiled region made part of a process.
static void case_publish(void) {
    static const int bodies[] = {6, 30, 126, 254};
    enum { LOOPS = 200, HEAT = 200000, BLOCK = 32, KINDS = sizeof bodies / sizeof *bodies };
    static loop_fn loops[KINDS][LOOPS];
    uint32_t *at = code;
    for (int k = 0; k < KINDS; k++) {
        for (int i = 0; i < LOOPS; i++) {
            loops[k][i] = (loop_fn)at;
            at = emit_loop(at, bodies[k], (uint32_t)(k * LOOPS + i));
        }
    }
    pid_t child = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (int k = 0; k < KINDS; k++) {
            int insts = bodies[k] + 2;
            struct counts before = counts();
            uint64_t start = now_ns(), sum = 0;
            long rounds = HEAT / (insts < BLOCK ? insts : BLOCK);
            for (int i = 0; i < LOOPS; i++) sum += (uint64_t)loops[k][i](rounds, 1);
            char name[32];
            snprintf(name, sizeof name, "%s-%d", pass ? "republish" : "publish", insts);
            report(name, now_ns() - start, LOOPS, sum, before);
        }
        if (pass == 0 && (child = fork()) != 0) break;
    }
    if (child > 0) waitpid(child, NULL, 0);
}

// One loop, run for `insts` instructions.
static void case_steady(uint64_t insts) {
    enum { BODY = 30 };
    emit_loop(code, BODY, 12345);
    struct counts before = counts();
    uint64_t start = now_ns();
    uint64_t sum = (uint64_t)((loop_fn)code)((long)(insts / (BODY + 2)), 1);
    report("steady", now_ns() - start, insts, sum, before);
}

// `long f(long n, void *target)`: `n` times a call or a jump to `target`, which adds one.
static void case_branches(uint64_t calls) {
    struct { const char *name; uint32_t call; int far; } kinds[] = {
        {"call-bl", 0, 0}, {"call-blr", BLR_X9, 0}, {"call-blr-far", BLR_X9, 1}, {"jump-br", BR_X9, 0},
    };
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        uint32_t *at = code + k * 65536, *start_at = at;
        // The callee: next to the loop, or far enough to be code the loop's region has not got.
        uint32_t *leaf = kinds[k].far ? at + 32768 : at + 64;
        uint32_t *fn = at;
        if (kinds[k].call == BR_X9) {
            // top: br x9 / exit: ret ; the block: add, subs, b.ne top, b exit.
            *at++ = MOV_X10_X0; *at++ = MOV_X9_X1; *at++ = MOV_X0_0;
            uint32_t *top = at;
            *at++ = BR_X9;
            uint32_t *exit = at;
            *at++ = RET;
            leaf[0] = ADD_X0_1; leaf[1] = SUBS_X10_1; leaf[2] = b_ne(top - (leaf + 2)); leaf[3] = b(exit - (leaf + 3));
            flush(leaf, leaf + 4);
        } else {
            *at++ = PUSH; *at++ = MOV_X10_X0; *at++ = MOV_X9_X1; *at++ = MOV_X0_0;
            uint32_t *top = at;
            *at = kinds[k].call ? kinds[k].call : bl(leaf - at);
            at++;
            *at++ = SUBS_X10_1;
            *at = b_ne(top - at);
            at++;
            *at++ = POP; *at++ = RET;
            leaf[0] = ADD_X0_1; leaf[1] = RET;
            flush(leaf, leaf + 2);
        }
        flush(start_at, at);
        struct counts before = counts();
        uint64_t start = now_ns();
        uint64_t sum = (uint64_t)((long (*)(long, void *))fn)((long)calls, leaf);
        report(kinds[k].name, now_ns() - start, calls, sum, before);
    }
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    uint64_t count = argc > 2 ? strtoull(argv[2], 0, 10) : 0;
    code = mmap(NULL, CODE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) { perror("mmap"); return 1; }
    if (!strcmp(mode, "publish")) {
        case_publish();
    } else if (!strcmp(mode, "steady")) {
        case_steady(count ? count : 400000000);
    } else if (!strcmp(mode, "branches")) {
        case_branches(count ? count : 20000000);
    } else {
        fprintf(stderr, "usage: jit publish | steady [INSTRUCTIONS] | branches [CALLS]\n");
        return 2;
    }
    return 0;
}
