/* The vector extension (V) in a translated executable (docs/abi.md section 16.9): built with
 * -march=rv64gcv, so the compiler vectorizes loops of its own as well as running the
 * intrinsics here. Every check compares with the same computation done one element at a
 * time, and prints one line. */
#include <pthread.h>
#include <riscv_vector.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define N 1000

static int failures;

static void check(const char *name, int ok) {
    printf("%s %s\n", name, ok ? "ok" : "FAILED");
    if (!ok) failures++;
}

/* Kept out of line, so each loop is vectorized by itself. */
__attribute__((noinline)) static void add_arrays(int32_t *d, const int32_t *a, const int32_t *b, int n) {
    for (int i = 0; i < n; i++) d[i] = a[i] * 3 + b[i];
}

__attribute__((noinline)) static void saxpy(float *y, const float *x, float a, int n) {
    for (int i = 0; i < n; i++) y[i] = a * x[i] + y[i];
}

static int32_t ia[N], ib[N], id[N];
static float fx[N], fy[N], fy2[N];
static double dx[N];

static void compiler_vectorized(void) {
    for (int i = 0; i < N; i++) {
        ia[i] = i * 7 - 300;
        ib[i] = (i * 13) ^ 0x55;
        fx[i] = (float)i * 0.25f;
        fy[i] = fy2[i] = (float)(N - i);
    }
    add_arrays(id, ia, ib, N);
    int ok = 1;
    for (int i = 0; i < N; i++) ok &= id[i] == ia[i] * 3 + ib[i];
    check("loop int32", ok);
    saxpy(fy, fx, 1.5f, N);
    ok = 1;
    for (int i = 0; i < N; i++) {
        volatile float want = 1.5f * fx[i] + fy2[i];
        ok &= fy[i] == want;
    }
    check("loop saxpy", ok);
    char s[300], t[300];
    for (int i = 0; i < 299; i++) s[i] = 'a' + i % 26;
    s[299] = 0;
    memcpy(t, s, sizeof s);
    check("memcpy strlen", strlen(t) == 299 && memcmp(s, t, sizeof s) == 0);
}

static void intrinsics(void) {
    /* A strip-mined sum and a dot product with reductions. */
    int64_t sum = 0, want = 0;
    for (int i = 0; i < N; i++) want += ia[i];
    vint64m1_t acc = __riscv_vmv_s_x_i64m1(0, 1);
    for (size_t i = 0, vl; i < N; i += vl) {
        vl = __riscv_vsetvl_e32m4(N - i);
        vint32m4_t v = __riscv_vle32_v_i32m4(ia + i, vl);
        acc = __riscv_vwredsum_vs_i32m4_i64m1(v, acc, vl);
    }
    sum = __riscv_vmv_x_s_i64m1_i64(acc);
    check("widening reduction", sum == want);

    for (int i = 0; i < N; i++) dx[i] = (double)i / 8.0;
    double dot = 0, dwant = 0;
    for (int i = 0; i < N; i++) dwant += dx[i] * dx[i];
    vfloat64m1_t dacc = __riscv_vfmv_s_f_f64m1(0.0, 1);
    for (size_t i = 0, vl; i < N; i += vl) {
        vl = __riscv_vsetvl_e64m2(N - i);
        vfloat64m2_t v = __riscv_vle64_v_f64m2(dx + i, vl);
        dacc = __riscv_vfredosum_vs_f64m2_f64m1(__riscv_vfmul_vv_f64m2(v, v, vl), dacc, vl);
    }
    dot = __riscv_vfmv_f_s_f64m1_f64(dacc);
    check("ordered fp reduction", dot == dwant);

    /* Masks, merge, compress, gather, slides. */
    size_t vl = __riscv_vsetvl_e32m1(4);
    int32_t src[4] = {5, -2, 9, -7}, out[4] = {0};
    vint32m1_t v = __riscv_vle32_v_i32m1(src, vl);
    vbool32_t neg = __riscv_vmslt_vx_i32m1_b32(v, 0, vl);
    vint32m1_t abs = __riscv_vmerge_vvm_i32m1(v, __riscv_vneg_v_i32m1(v, vl), neg, vl);
    __riscv_vse32_v_i32m1(out, abs, vl);
    check("mask merge", out[0] == 5 && out[1] == 2 && out[2] == 9 && out[3] == 7);
    check("cpop first", __riscv_vcpop_m_b32(neg, vl) == 2 && __riscv_vfirst_m_b32(neg, vl) == 1);
    vint32m1_t packed = __riscv_vcompress_vm_i32m1(v, neg, vl);
    memset(out, 0, sizeof out);
    __riscv_vse32_v_i32m1(out, packed, 2);
    check("compress", out[0] == -2 && out[1] == -7);
    uint32_t idx[4] = {3, 3, 0, 1};
    vint32m1_t g = __riscv_vrgather_vv_i32m1(v, __riscv_vle32_v_u32m1(idx, vl), vl);
    __riscv_vse32_v_i32m1(out, g, vl);
    check("gather", out[0] == -7 && out[1] == -7 && out[2] == 5 && out[3] == -2);
    vint32m1_t down = __riscv_vslidedown_vx_i32m1(v, 1, vl);
    __riscv_vse32_v_i32m1(out, down, vl);
    check("slidedown", out[0] == -2 && out[1] == 9 && out[2] == -7 && out[3] == 0);

    /* Strided, indexed and segment accesses. */
    int16_t grid[24];
    for (int i = 0; i < 24; i++) grid[i] = (int16_t)(i * 3);
    size_t vl16 = __riscv_vsetvl_e16m1(6);
    vint16m1_t col = __riscv_vlse16_v_i16m1(grid + 1, 4 * sizeof(int16_t), vl16);
    int16_t c[8] = {0};
    __riscv_vse16_v_i16m1(c, col, vl16);
    check("strided", c[0] == 3 && c[1] == 15 && c[5] == 63);
    uint16_t offs[6] = {46, 0, 2, 44, 10, 20};
    vint16m1_t pick = __riscv_vluxei16_v_i16m1(grid, __riscv_vle16_v_u16m1(offs, vl16), vl16);
    __riscv_vse16_v_i16m1(c, pick, vl16);
    check("indexed", c[0] == 69 && c[1] == 0 && c[2] == 3 && c[3] == 66 && c[4] == 15 && c[5] == 30);
    vint16m1x2_t pair = __riscv_vlseg2e16_v_i16m1x2(grid, vl16);
    __riscv_vse16_v_i16m1(c, __riscv_vget_v_i16m1x2_i16m1(pair, 1), vl16);
    check("segment", c[0] == 3 && c[1] == 9 && c[5] == 33);

    /* Widening, narrowing, conversions. */
    vl = __riscv_vsetvl_e32m1(4);
    float f4[4] = {1.5f, -2.5f, 1e10f, -0.4f};
    vint32m1_t conv = __riscv_vfcvt_rtz_x_f_v_i32m1(__riscv_vle32_v_f32m1(f4, vl), vl);
    __riscv_vse32_v_i32m1(out, conv, vl);
    check("fcvt rtz", out[0] == 1 && out[1] == -2 && out[2] == INT32_MAX && out[3] == 0);
    double d4[4];
    __riscv_vse64_v_f64m2(d4, __riscv_vfwcvt_f_f_v_f64m2(__riscv_vle32_v_f32m1(f4, vl), vl), vl);
    check("fwcvt", d4[0] == 1.5 && d4[1] == -2.5 && d4[3] == (double)-0.4f);
    int64_t w4[4] = {1000, -1000, 70000, -70000};
    int16_t n4[4];
    __riscv_vsetvl_e64m2(4);
    vint16mf2_t nar = __riscv_vnclip_wx_i16mf2(__riscv_vnsra_wx_i32m1(__riscv_vle64_v_i64m2(w4, 4), 0, 4), 0, __RISCV_VXRM_RNU, 4);
    __riscv_vse16_v_i16mf2(n4, nar, 4);
    check("narrow clip", n4[0] == 1000 && n4[1] == -1000 && n4[2] == INT16_MAX && n4[3] == INT16_MIN);
}

static uint64_t csr_vlenb(void) { uint64_t x; __asm__ volatile("csrr %0, vlenb" : "=r"(x)); return x; }
static uint64_t csr_vl(void) { uint64_t x; __asm__ volatile("csrr %0, vl" : "=r"(x)); return x; }
static uint64_t csr_vtype(void) { uint64_t x; __asm__ volatile("csrr %0, vtype" : "=r"(x)); return x; }

static void csrs(void) {
    check("vlenb", csr_vlenb() == 16);
    size_t vl = __riscv_vsetvl_e8m8(1000);
    check("vlmax e8m8", vl == 128 && csr_vl() == 128 && csr_vtype() == 0xc3);
    uint64_t vxrm;
    /* The narrowing clip above saturated: vxsat is set until written. */
    __asm__ volatile("csrw vcsr, zero\n\tcsrwi vxrm, 2\n\tcsrr %0, vxrm" : "=r"(vxrm));
    uint64_t vcsr;
    __asm__ volatile("csrr %0, vcsr" : "=r"(vcsr));
    check("vxrm vcsr", vxrm == 2 && vcsr == 4);
    __riscv_vsetvl_e8m1(16);
    int8_t big[16];
    for (int i = 0; i < 16; i++) big[i] = 120;
    vint8m1_t s = __riscv_vsadd_vx_i8m1(__riscv_vle8_v_i8m1(big, 16), 100, 16);
    __riscv_vse8_v_i8m1(big, s, 16);
    uint64_t sat;
    __asm__ volatile("csrr %0, vxsat" : "=r"(sat));
    check("saturate vxsat", big[0] == INT8_MAX && big[15] == INT8_MAX && sat == 1);
    __asm__ volatile("csrw vcsr, zero");
}

/* The riscv64 signal frame: after the floating-point state, the header of the vector
 * context, then struct __riscv_v_ext_state. */
static volatile uint32_t seen_magic;
static volatile uint64_t seen_vl, seen_vtype, seen_vlenb, seen_v8;

static void on_usr1(int sig, siginfo_t *info, void *ctx) {
    (void)sig; (void)info;
    ucontext_t *uc = ctx;
    unsigned char *fp = (unsigned char *)&uc->uc_mcontext.__fpregs;
    uint32_t *hdr = (uint32_t *)(fp + 520);
    seen_magic = hdr[0];
    uint64_t *state = (uint64_t *)(hdr + 2);
    seen_vl = state[1];
    seen_vtype = state[2];
    seen_vlenb = state[4];
    const uint64_t *data = (const uint64_t *)state[5];
    seen_v8 = data[8 * 2];
    /* Clobber every vector register and the configuration: the interrupted code must not see
     * it. */
    __asm__ volatile("vsetvli t0, zero, e64, m8, ta, ma\n\t"
                     "vmv.v.i v0, -1\n\tvmv.v.i v8, -1\n\tvmv.v.i v16, -1\n\tvmv.v.i v24, -1" ::: "t0", "memory");
}

static void signals(void) {
    struct sigaction sa = {0};
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    uint64_t in[2] = {0x1122334455667788ull, 0x99aabbccddeeff00ull}, out[2] = {0};
    uint64_t vl;
    __asm__ volatile("vsetivli %0, 2, e64, m1, ta, ma\n\tvle64.v v8, (%1)" : "=&r"(vl) : "r"(in) : "memory");
    raise(SIGUSR1);
    uint64_t vl_after = csr_vl(), vtype_after = csr_vtype();
    __asm__ volatile("vse64.v v8, (%0)" : : "r"(out) : "memory");
    check("signal frame vector context", seen_magic == 0x53465457 && seen_vl == 2 && seen_vtype == 0xd8 && seen_vlenb == 16 && seen_v8 == in[0]);
    check("vector state after handler", vl_after == 2 && vtype_after == 0xd8 && out[0] == in[0] && out[1] == in[1]);
}

static void process(void) {
    __riscv_vsetvl_e32m1(4);
    int32_t base[4] = {1, 2, 3, 4};
    vint32m1_t v = __riscv_vle32_v_i32m1(base, 4);
    (void)v;
    pid_t pid = fork();
    if (pid == 0) {
        int32_t r[4];
        size_t vl = __riscv_vsetvl_e32m1(4);
        vint32m1_t x = __riscv_vadd_vx_i32m1(__riscv_vle32_v_i32m1(base, vl), 10, vl);
        __riscv_vse32_v_i32m1(r, x, vl);
        _exit(r[0] == 11 && r[3] == 14 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    check("fork child vectors", WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void *worker(void *arg) {
    intptr_t k = (intptr_t)arg;
    int64_t total = 0;
    for (int round = 0; round < 200; round++) {
        /* Each thread its own element width, so their vtype differ. */
        if (k % 2) {
            size_t vl = __riscv_vsetvl_e16m2(N);
            vint16m2_t a = __riscv_vmv_v_x_i16m2((int16_t)k, vl);
            vint32m1_t s = __riscv_vwredsum_vs_i16m2_i32m1(a, __riscv_vmv_s_x_i32m1(0, 1), vl);
            total += __riscv_vmv_x_s_i32m1_i32(s);
        } else {
            size_t vl = __riscv_vsetvl_e64m1(N);
            vint64m1_t a = __riscv_vmv_v_x_i64m1(k, vl);
            total += __riscv_vmv_x_s_i64m1_i64(__riscv_vredsum_vs_i64m1_i64m1(a, __riscv_vmv_s_x_i64m1(0, 1), vl));
        }
        if (round % 50 == 0) sched_yield();
    }
    return (void *)(intptr_t)total;
}

static void threads(void) {
    pthread_t t[4];
    for (intptr_t k = 0; k < 4; k++) pthread_create(&t[k], 0, worker, (void *)k);
    int ok = 1;
    for (intptr_t k = 0; k < 4; k++) {
        void *r;
        pthread_join(t[k], &r);
        intptr_t lanes = k % 2 ? 16 : 2;
        ok &= (intptr_t)r == 200 * lanes * k;
    }
    check("threads", ok);
}

int main(void) {
    compiler_vectorized();
    intrinsics();
    csrs();
    signals();
    process();
    threads();
    printf("failures %d\n", failures);
    return failures != 0;
}
