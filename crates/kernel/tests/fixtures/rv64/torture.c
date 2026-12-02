// A `linux/riscv64` program for the ahead-of-time translator (`docs/arch.md` section 8.12).
// It prints results that must match a native build of the same source: integer and
// floating-point arithmetic, jump tables, calls through pointers, `setjmp`/`longjmp`, the heap,
// atomics and thread-local storage. See README.md for how the binary was built.
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state = 0x9e3779b97f4a7c15ull;
static uint64_t rng(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

__attribute__((noinline)) static int64_t sdiv(int64_t a, int64_t b) { return b == 0 ? -1 : (a == INT64_MIN && b == -1 ? a : a / b); }
__attribute__((noinline)) static int32_t sdivw(int32_t a, int32_t b) { return b == 0 ? -1 : (a == INT32_MIN && b == -1 ? a : a / b); }

static void integers(void) {
    uint64_t acc = 0;
    for (int i = 0; i < 20000; i++) {
        uint64_t a = rng(), b = rng();
        int sh = (int)(b & 63);
        acc += a * b;
        acc ^= (uint64_t)(((__int128)(int64_t)a * (int64_t)b) >> 64);
        acc += (uint64_t)(((unsigned __int128)a * b) >> 64);
        acc ^= (uint64_t)(((__int128)(int64_t)a * (unsigned __int128)b) >> 64);
        acc += a << sh;
        acc ^= a >> sh;
        acc += (uint64_t)((int64_t)a >> sh);
        acc ^= (uint64_t)sdiv((int64_t)a, (int64_t)(b >> 40));
        acc += b ? a % b : a;
        acc ^= b ? a / (b >> 33 | 1) : 0;
        acc += (uint64_t)(int64_t)sdivw((int32_t)a, (int32_t)(b >> 50));
        acc ^= (uint32_t)a >> (sh & 31);
        acc += (uint64_t)(int64_t)((int32_t)a >> (sh & 31));
        acc ^= (uint64_t)(int64_t)((int32_t)a * (int32_t)b);
        acc += (uint32_t)a % ((uint32_t)b | 1);
        acc ^= (uint64_t)__builtin_popcountll(a) + (uint64_t)__builtin_clzll(a | 1) + (uint64_t)__builtin_ctzll(b | 1);
        acc += (int64_t)a < (int64_t)b;
        acc += a < b;
    }
    printf("integers %016llx\n", (unsigned long long)acc);
    printf("div edge %lld %lld %d\n", (long long)sdiv(INT64_MIN, -1), (long long)sdiv(7, 0), sdivw(INT32_MIN, -1));
}

static void floats(void) {
    double sum = 0;
    float fsum = 0;
    uint64_t bits = 0;
    for (int i = 1; i <= 5000; i++) {
        double x = (double)(rng() >> 11) / 9007199254740992.0 * 100.0 - 50.0;
        float f = (float)x;
        sum += sqrt(fabs(x)) + sin(x) * cos(x) + fma(x, x, 1.0) / i;
        sum += fmin(x, 1.0) + fmax(x, -1.0) + floor(x) + ceil(x) + trunc(x) + round(x) + rint(x);
        fsum += sqrtf(fabsf(f)) + f * f / (float)i + fminf(f, 2.0f) - fmaxf(f, -2.0f);
        bits += (uint64_t)(int64_t)x + (uint64_t)(int32_t)f + (uint64_t)(uint32_t)fabs(x) + (uint64_t)fabs(x * 1e6);
        bits ^= (uint64_t)llround(x * 1000.0) + (uint64_t)lrintf(f * 10.0f);
        double y = copysign(x, -1.0) + (x < 0 ? -x : x);
        memcpy(&bits, &(uint64_t){bits ^ (uint64_t)(y != 0.0)}, 8);
        sum += (double)(int64_t)rng() * 1e-18 + (double)(uint32_t)rng() * 1e-9 + (float)(uint64_t)rng() * 1e-19f;
    }
    volatile double zero = 0.0, big = 1e300, nan = NAN;
    printf("floats %.17g %.9g %016llx\n", sum, (double)fsum, (unsigned long long)bits);
    printf("fp edge %lld %lld %d %u %llu %d %d\n", (long long)(int64_t)(big * big), (long long)(int64_t)(-big * big),
           (int)(big), (unsigned)(-1.5 + zero), (unsigned long long)(uint64_t)(big), isnan(nan + 1.0), isinf(1.0 / zero));
    printf("fp fmt %g %e %.3f %a %g %g\n", 3.14159265358979, 1.0 / 3.0, 2.5, 0.1, 1e-310, -0.0);
    volatile double tiny = 1e-310;
    printf("classify %d %d %d %d %d\n", fpclassify(zero) == FP_ZERO, fpclassify(tiny) == FP_SUBNORMAL, fpclassify(1.0 + zero) == FP_NORMAL,
           fpclassify(1 / zero) == FP_INFINITE, fpclassify(nan) == FP_NAN);
    printf("strtod %.17g %.9g\n", strtod("1.7976931348623157e308", NULL), (double)strtof("3.4028235e38", NULL));
}

typedef int (*binop)(int, int);
static int op_add(int a, int b) { return a + b; }
static int op_sub(int a, int b) { return a - b; }
static int op_mul(int a, int b) { return a * b; }
static int op_xor(int a, int b) { return a ^ b; }
static binop ops[] = {op_add, op_sub, op_mul, op_xor};

__attribute__((noinline)) static int sw(int x) {
    switch (x) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 37;
    case 3: return 41;
    case 4: return 58;
    case 5: return 63;
    case 6: return 79;
    case 7: return 80;
    case 8: return 97;
    case 9: return 105;
    default: return -1;
    }
}

__attribute__((noinline)) static int vsum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    int s = 0;
    for (int i = 0; i < n; i++) s += va_arg(ap, int);
    va_end(ap);
    return s;
}

__attribute__((noinline)) static uint64_t fib(unsigned n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
__attribute__((noinline)) static unsigned depth(unsigned n) { volatile char pad[64]; pad[0] = (char)n; return n == 0 ? 0 : 1 + depth(n - 1) + (unsigned)(pad[0] & 0); }

static jmp_buf jb;
__attribute__((noinline)) static void thrower(int n) {
    if (n == 0) longjmp(jb, 99);
    thrower(n - 1);
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static void control(void) {
    int acc = 0;
    for (int i = 0; i < 1000; i++) acc = ops[i & 3](acc, sw(i % 12)) + vsum(3, i, acc & 0xff, 7);
    printf("control %d fib %llu depth %u\n", acc, (unsigned long long)fib(27), depth(20000));
    volatile int stage = 0;
    int code = setjmp(jb);
    if (code == 0) {
        stage = 1;
        thrower(50);
    }
    printf("longjmp code %d stage %d\n", code, stage);

    enum { N = 5000 };
    uint32_t *v = malloc(N * sizeof *v);
    for (int i = 0; i < N; i++) v[i] = (uint32_t)rng();
    qsort(v, N, sizeof *v, cmp_u32);
    uint32_t h = 0;
    for (int i = 0; i < N; i++) h = h * 31 + v[i];
    int sorted = 1;
    for (int i = 1; i < N; i++) sorted &= v[i - 1] <= v[i];
    printf("qsort %08x sorted %d\n", h, sorted);
    free(v);
}

static void memory(void) {
    char *blocks[64] = {0};
    uint64_t h = 0;
    for (int i = 0; i < 4000; i++) {
        int slot = (int)(rng() & 63);
        size_t size = (size_t)(rng() % 5000) + 1;
        free(blocks[slot]);
        blocks[slot] = malloc(size);
        memset(blocks[slot], (int)(size & 0xff), size);
        h = h * 1099511628211ull + (unsigned char)blocks[slot][size / 2];
    }
    char *big = calloc(1, 8 << 20);
    for (size_t i = 0; i < (8u << 20); i += 4097) big[i] = (char)i;
    for (size_t i = 0; i < (8u << 20); i += 4097) h += (unsigned char)big[i];
    char buf[128];
    snprintf(buf, sizeof buf, "%s|%5d|%-5d|%05x|%c|%lu", "str", 42, -7, 0xbeef, 'z', (unsigned long)strlen("twelve chars"));
    memmove(buf + 1, buf, strlen(buf) + 1);
    printf("memory %016llx %s %d\n", (unsigned long long)h, buf, strcmp("abc", "abd"));
    for (int i = 0; i < 64; i++) free(blocks[i]);
    free(big);
}

static void atomics(void) {
    _Atomic uint64_t a = 5;
    _Atomic uint32_t b = 7;
    _Atomic uint8_t c = 1;
    uint64_t e = 5;
    int ok = atomic_compare_exchange_strong(&a, &e, 9);
    e = 1;
    int bad = atomic_compare_exchange_strong(&a, &e, 100);
    atomic_fetch_add(&a, 3);
    atomic_fetch_sub(&b, 9);
    atomic_fetch_or(&b, 0x100);
    atomic_fetch_and(&b, ~2u);
    atomic_fetch_xor(&c, 0xff);
    uint64_t old = atomic_exchange(&a, 77);
    printf("atomics %d %d %llu %llu %u %u %llu\n", ok, bad, (unsigned long long)e, (unsigned long long)old, (unsigned)b, (unsigned)c, (unsigned long long)a);
}

// Thread-local storage with initializers, which libc finds through `AT_PHDR`.
static __thread int tls_counter = 41;
static __thread char tls_tag[8] = "tls-ok";
static __thread long tls_zeroed[4];

__attribute__((noinline)) static int tls_bump(void) { return ++tls_counter; }

int main(int argc, char **argv) {
    printf("tls %d %s %ld\n", tls_bump(), tls_tag, tls_zeroed[3]);
    integers();
    floats();
    control();
    memory();
    atomics();
    const char *mode = getenv("RV64_MODE");
    printf("args %d %s env %s\n", argc, argc > 1 ? argv[1] : "-", mode ? mode : "-");
    return 0;
}
