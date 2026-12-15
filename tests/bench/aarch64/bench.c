// The benchmark of arch-plan M4-21: the same program as a `linux/riscv64` executable, which
// the kernel translates ahead of time (`docs/abi.md` §16), as a wasm64 module, and natively.
//
//     bench compute | calls | threads
//
// Each case prints one line, `case=<name> ns=<time> check=<value>`: the time is measured in
// the program around the work alone, so start-up, translation and compilation are not in it,
// and `check` is the same for every build. See README.md for how the binaries are built.

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NOINLINE __attribute__((noinline))

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static void report(const char *name, uint64_t start, uint64_t check) {
    uint64_t ns = now_ns() - start;
    printf("case=%s ns=%llu check=%llu\n", name, (unsigned long long)ns, (unsigned long long)check);
    fflush(stdout);
}

// --- compute: integer, floating point and memory, in loops with no calls ---

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// SHA-256 compression over `blocks` 64-byte blocks: rotates, adds and table loads.
static void sha256_blocks(uint32_t h[8], const uint8_t *p, size_t blocks) {
    for (; blocks; blocks--, p += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
            uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
}

static void case_sha256(void) {
    size_t size = 1 << 20;
    uint8_t *buf = malloc(size);
    for (size_t i = 0; i < size; i++) buf[i] = (uint8_t)(i * 131 + (i >> 9));
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint64_t start = now_ns();
    for (int round = 0; round < 64; round++) sha256_blocks(h, buf, size / 64);
    report("sha256", start, (uint64_t)h[0] << 32 | h[7]);
    free(buf);
}

// The n-body simulation of the Computer Language Benchmarks Game: doubles and `sqrt`.
struct body { double x, y, z, vx, vy, vz, m; };

static void case_nbody(void) {
    const double pi = 3.141592653589793, days = 365.24, solar = 4 * pi * pi;
    struct body b[5] = {
        {0, 0, 0, 0, 0, 0, solar},
        {4.84143144246472090e+00, -1.16032004402742839e+00, -1.03622044471123109e-01, 1.66007664274403694e-03 * days,
         7.69901118419740425e-03 * days, -6.90460016972063023e-05 * days, 9.54791938424326609e-04 * solar},
        {8.34336671824457987e+00, 4.12479856412430479e+00, -4.03523417114321381e-01, -2.76742510726862411e-03 * days,
         4.99852801234917238e-03 * days, 2.30417297573763929e-05 * days, 2.85885980666130812e-04 * solar},
        {1.28943695621391310e+01, -1.51111514016986312e+01, -2.23307578892655734e-01, 2.96460137564761618e-03 * days,
         2.37847173959480950e-03 * days, -2.96589568540237556e-05 * days, 4.36624404335156298e-05 * solar},
        {1.53796971148509165e+01, -2.59193146099879641e+01, 1.79258772950371181e-01, 2.68067772490389322e-03 * days,
         1.62824170038242295e-03 * days, -9.51592254519715870e-05 * days, 5.15138902046611451e-05 * solar},
    };
    uint64_t start = now_ns();
    for (int step = 0; step < 5000000; step++) {
        for (int i = 0; i < 5; i++) {
            for (int j = i + 1; j < 5; j++) {
                double dx = b[i].x - b[j].x, dy = b[i].y - b[j].y, dz = b[i].z - b[j].z;
                double d2 = dx * dx + dy * dy + dz * dz;
                double mag = 0.01 / (d2 * __builtin_sqrt(d2));
                b[i].vx -= dx * b[j].m * mag; b[i].vy -= dy * b[j].m * mag; b[i].vz -= dz * b[j].m * mag;
                b[j].vx += dx * b[i].m * mag; b[j].vy += dy * b[i].m * mag; b[j].vz += dz * b[i].m * mag;
            }
        }
        for (int i = 0; i < 5; i++) {
            b[i].x += 0.01 * b[i].vx; b[i].y += 0.01 * b[i].vy; b[i].z += 0.01 * b[i].vz;
        }
    }
    double e = 0;
    for (int i = 0; i < 5; i++) e += b[i].x + b[i].y + b[i].z;
    report("nbody", start, (uint64_t)(int64_t)(e * 1e9));
}

// A 256 x 256 matrix product in doubles, `i-k-j` order: loads, stores and multiply-adds.
static void case_matmul(void) {
    enum { N = 256 };
    double *a = malloc(sizeof(double) * N * N), *b = malloc(sizeof(double) * N * N), *c = malloc(sizeof(double) * N * N);
    for (int i = 0; i < N * N; i++) { a[i] = (i % 17) * 0.25; b[i] = (i % 13) * 0.5; }
    uint64_t start = now_ns();
    double sum = 0;
    for (int round = 0; round < 64; round++) {
        memset(c, 0, sizeof(double) * N * N);
        for (int i = 0; i < N; i++)
            for (int k = 0; k < N; k++) {
                double aik = a[i * N + k];
                for (int j = 0; j < N; j++) c[i * N + j] += aik * b[k * N + j];
            }
        sum += c[round * 1000 % (N * N)];
    }
    report("matmul", start, (uint64_t)sum);
    free(a); free(b); free(c);
}

// --- calls: direct, and through pointers ---

NOINLINE static uint64_t fib(uint32_t n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

static void case_fib(void) {
    uint64_t start = now_ns();
    report("fib", start, fib(38));
}

NOINLINE static uint64_t op_add(uint64_t a, uint64_t b) { return a + b; }
NOINLINE static uint64_t op_xor(uint64_t a, uint64_t b) { return a ^ (b << 1); }
NOINLINE static uint64_t op_mul(uint64_t a, uint64_t b) { return a * (b | 1); }
NOINLINE static uint64_t op_sub(uint64_t a, uint64_t b) { return a - (b >> 1); }

// A volatile table, so the compiler cannot turn the calls into direct ones.
static uint64_t (*volatile ops[4])(uint64_t, uint64_t) = {op_add, op_xor, op_mul, op_sub};

static void case_indirect(void) {
    uint64_t acc = 1;
    uint64_t start = now_ns();
    for (uint64_t i = 0; i < 160000000; i++) acc = ops[i & 3](acc, i);
    report("indirect", start, acc);
}

static int compare(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

typedef int (*compare_fn)(const void *, const void *);

// Read through a volatile, so the sort cannot be specialised for `compare`.
static volatile compare_fn sort_compare = compare;

static void sift(uint32_t *v, size_t root, size_t n, compare_fn cmp) {
    for (;;) {
        size_t child = 2 * root + 1;
        if (child >= n) return;
        if (child + 1 < n && cmp(&v[child], &v[child + 1]) < 0) child++;
        if (cmp(&v[root], &v[child]) >= 0) return;
        uint32_t t = v[root]; v[root] = v[child]; v[child] = t;
        root = child;
    }
}

// A heap sort in the program, not libc's `qsort`: the two libcs sort differently (Zig's has
// its own), and this case is about the calls to the comparison, the same in every build.
NOINLINE static void heap_sort(uint32_t *v, size_t n, compare_fn cmp) {
    for (size_t start = n / 2; start-- > 0;) sift(v, start, n, cmp);
    for (size_t end = n; end-- > 1;) {
        uint32_t t = v[0]; v[0] = v[end]; v[end] = t;
        sift(v, 0, end, cmp);
    }
}

static void case_sort(void) {
    size_t n = 1 << 20;
    uint32_t *v = malloc(n * sizeof *v);
    uint32_t seed = 12345;
    for (size_t i = 0; i < n; i++) { seed = seed * 1103515245u + 12345u; v[i] = seed >> 1; }
    uint64_t start = now_ns();
    heap_sort(v, n, sort_compare);
    report("sort", start, (uint64_t)v[0] + v[n / 2] + v[n - 1]);
    free(v);
}

// --- threads: create and join, one at a time ---

static void *thread_body(void *arg) { return (void *)((uintptr_t)arg * 2); }

static void case_threads(void) {
    uint64_t sum = 0;
    uint64_t start = now_ns();
    for (uintptr_t i = 0; i < 2000; i++) {
        pthread_t t;
        void *ret = 0;
        if (pthread_create(&t, 0, thread_body, (void *)i)) break;
        pthread_join(t, &ret);
        sum += (uintptr_t)ret;
    }
    report("threads", start, sum);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "compute")) {
        case_sha256();
        case_nbody();
        case_matmul();
    } else if (!strcmp(mode, "calls")) {
        case_fib();
        case_indirect();
        case_sort();
    } else if (!strcmp(mode, "threads")) {
        case_threads();
    } else {
        fprintf(stderr, "usage: bench compute | calls | threads\n");
        return 2;
    }
    return 0;
}
