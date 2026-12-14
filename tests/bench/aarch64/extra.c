// Cases of the AArch64 benchmark that `../rv64/bench.c` does not have
// (`tests/bench/aarch64_exe.py`): Advanced SIMD written as such, and indirect branches.
//
//     extra simd | dispatch
//
// Each case prints one line, `case=<name> ns=<time> n=<count> check=<value>`, as `bench.c`
// does; `n` is how many of the thing the case is about it executed (SIMD instructions,
// dispatches), so a time per one can be given.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NOINLINE __attribute__((noinline))

typedef uint32_t u32x4 __attribute__((vector_size(16)));
typedef uint8_t u8x16 __attribute__((vector_size(16)));
typedef float f32x4 __attribute__((vector_size(16)));

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void report(const char *name, uint64_t start, uint64_t n, uint64_t check) {
    uint64_t ns = now_ns() - start;
    printf("case=%s ns=%llu n=%llu check=%llu\n", name, (unsigned long long)ns, (unsigned long long)n,
           (unsigned long long)check);
    fflush(stdout);
}

// --- simd: vector instructions the compiler was asked for, not ones it found ---

// A xorshift generator in four lanes: seven vector instructions on registers and no memory.
NOINLINE static u32x4 xorshift(u32x4 x, uint64_t rounds) {
    u32x4 acc = {0, 0, 0, 0};
    for (uint64_t i = 0; i < rounds; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        acc += x;
    }
    return acc;
}

static void case_simd_int(void) {
    enum { ROUNDS = 4000000 };
    u32x4 seed = {2463534242u, 362436069u, 521288629u, 88675123u};
    uint64_t start = now_ns();
    u32x4 acc = xorshift(seed, ROUNDS);
    report("simd-int", start, 7ull * ROUNDS, (uint64_t)acc[0] + acc[1] + acc[2] + acc[3]);
}

// Counting the bytes equal to one value, sixteen at a time: a load, a compare and a
// subtract. It is how a C library or Go's `bytes.Count` goes through text.
NOINLINE static uint64_t count_bytes(const uint8_t *p, size_t size, uint8_t value) {
    u8x16 needle = {value, value, value, value, value, value, value, value,
                    value, value, value, value, value, value, value, value};
    uint64_t total = 0;
    for (size_t at = 0; at < size;) {
        u8x16 acc = {0};
        // A lane counts to 255 at most before it is added up.
        for (int i = 0; i < 255 && at < size; i++, at += 16) {
            u8x16 v;
            memcpy(&v, p + at, 16);
            acc -= (u8x16)(v == needle);
        }
        for (int lane = 0; lane < 16; lane++) total += acc[lane];
    }
    return total;
}

static void case_simd_bytes(void) {
    enum { SIZE = 1 << 20, ROUNDS = 64 };
    uint8_t *buf = malloc(SIZE);
    for (size_t i = 0; i < SIZE; i++) buf[i] = (uint8_t)(i * 131 + (i >> 9));
    uint64_t start = now_ns();
    uint64_t total = 0;
    for (int round = 0; round < ROUNDS; round++) total += count_bytes(buf, SIZE, (uint8_t)(round * 37));
    report("simd-bytes", start, 2ull * ROUNDS * (SIZE / 16), total);
    free(buf);
}

// `y = y * a + x` over single-precision arrays: two loads, a multiply, an add and a store.
NOINLINE static void scale_add(float *y, const float *x, float a, size_t n) {
    f32x4 va = {a, a, a, a};
    for (size_t i = 0; i < n; i += 4) {
        f32x4 vx, vy;
        memcpy(&vx, x + i, 16);
        memcpy(&vy, y + i, 16);
        vy = vy * va + vx;
        memcpy(y + i, &vy, 16);
    }
}

static void case_simd_float(void) {
    enum { N = 4096, ROUNDS = 8000 };
    float *x = malloc(sizeof(float) * N), *y = malloc(sizeof(float) * N);
    for (int i = 0; i < N; i++) { x[i] = (float)(i % 31) * 0.125f; y[i] = (float)(i % 7); }
    uint64_t start = now_ns();
    for (int round = 0; round < ROUNDS; round++) scale_add(y, x, 0.5f, N);
    double sum = 0;
    for (int i = 0; i < N; i++) sum += y[i];
    report("simd-float", start, 2ull * ROUNDS * (N / 4), (uint64_t)(sum * 16));
    free(x); free(y);
}

// --- dispatch: an interpreter's loop, which is an indirect branch per operation ---

enum { OP_ADD, OP_XOR, OP_MUL, OP_SHR, OP_LOOP, OP_HALT };

// Read through a volatile pointer, so neither interpreter is specialised for the program.
static const uint8_t program[] = {OP_ADD, OP_XOR, OP_MUL, OP_SHR, OP_ADD, OP_XOR, OP_LOOP, OP_HALT};
static const uint8_t *volatile program_at = program;

// Threaded code: every operation ends in its own `goto *`, a `br` to an address from a table
// of labels. The translator cannot tell where such a branch goes.
NOINLINE static uint64_t run_threaded(const uint8_t *code, uint64_t loops) {
    static const void *const labels[] = {&&op_add, &&op_xor, &&op_mul, &&op_shr, &&op_loop, &&op_halt};
    const uint8_t *pc = code;
    uint64_t acc = 1;
#define NEXT goto *labels[*pc++]
    NEXT;
op_add: acc += loops; NEXT;
op_xor: acc ^= acc << 7; NEXT;
op_mul: acc *= 0x9e3779b97f4a7c15ull; NEXT;
op_shr: acc ^= acc >> 29; NEXT;
op_loop: if (--loops) pc = code; NEXT;
op_halt: return acc;
#undef NEXT
}

// The same interpreter as a `switch` in a loop: one `br` through a jump table, which the
// translator reads.
NOINLINE static uint64_t run_switch(const uint8_t *code, uint64_t loops) {
    const uint8_t *pc = code;
    uint64_t acc = 1;
    for (;;) {
        switch (*pc++) {
        case OP_ADD: acc += loops; break;
        case OP_XOR: acc ^= acc << 7; break;
        case OP_MUL: acc *= 0x9e3779b97f4a7c15ull; break;
        case OP_SHR: acc ^= acc >> 29; break;
        case OP_LOOP: if (--loops) pc = code; break;
        default: return acc;
        }
    }
}

static void case_dispatch(void) {
    enum { LOOPS = 20000000, PER_LOOP = 7 };
    uint64_t start = now_ns();
    report("dispatch-goto", start, (uint64_t)LOOPS * PER_LOOP, run_threaded(program_at, LOOPS));
    start = now_ns();
    report("dispatch-switch", start, (uint64_t)LOOPS * PER_LOOP, run_switch(program_at, LOOPS));
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "simd")) {
        case_simd_int();
        case_simd_bytes();
        case_simd_float();
    } else if (!strcmp(mode, "dispatch")) {
        case_dispatch();
    } else {
        fprintf(stderr, "usage: extra simd | dispatch\n");
        return 2;
    }
    return 0;
}
