// Synchronous fault delivery outside the null page (`docs/abi.md` §18.6, SUB-2742):
// stack overflow on `sigaltstack`, stack overflow without an altstack, `mprotect` write
// barriers with full register/flag/SIMD verification and retry, `PROT_NONE` skip and
// redirect, unmapped address probing (both low and high addresses), misaligned atomics
// (`SIGBUS` / `BUS_ADRALN`), faulting inside a hot register-heavy loop (borrowing loops in
// arm64 own code), and `fork` after fault recovery.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static size_t page_size;
static sigjmp_buf jump_env;
static volatile int stack_depth;
static volatile int saw_sig;
static volatile int saw_code;
static volatile uintptr_t saw_addr;
static volatile uintptr_t saw_far;
static volatile uintptr_t saw_pc;
static volatile int saw_on_alt;
static char alt_buf[65536];

static struct fpsimd_context *find_fpsimd(ucontext_t *uc) {
    unsigned char *p = (unsigned char *)uc->uc_mcontext.__reserved;
    unsigned char *end = p + sizeof uc->uc_mcontext.__reserved;
    while (p + 8 <= end) {
        uint32_t magic, size;
        memcpy(&magic, p, 4);
        memcpy(&size, p + 4, 4);
        if (magic == 0 && size == 0)
            return NULL;
        if (magic == FPSIMD_MAGIC && size >= sizeof(struct fpsimd_context) && p + size <= end)
            return (struct fpsimd_context *)p;
        if (size < 8 || p + size > end)
            return NULL;
        p += size;
    }
    return NULL;
}

// --- 1. Stack overflow (SUB-2742 reproducer) -------------------------------------------------

static void on_stack_segv(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    char local = 0;
    uintptr_t sp = (uintptr_t)&local;
    uintptr_t lo = (uintptr_t)alt_buf;
    uintptr_t hi = lo + sizeof alt_buf;
    saw_sig = sig;
    saw_code = info->si_code;
    saw_addr = (uintptr_t)info->si_addr;
    saw_on_alt = (sp >= lo && sp < hi) ? 1 : 0;
    siglongjmp(jump_env, 1);
}

static volatile unsigned char *volatile stack_sink;

__attribute__((noinline)) static int down(int n) {
    volatile char pad[256];
    pad[0] = (char)n;
    pad[255] = (char)(n >> 1);
    stack_sink = (volatile unsigned char *)pad;
    stack_depth = n;
    if (n > 1000000)
        return pad[0];
    return pad[0] + down(n + 1) + pad[255];
}

static void on_unexpected_segv(int sig, siginfo_t *info, void *ctx) {
    (void)sig;
    (void)info;
    (void)ctx;
    _exit(98);
}

static void test_stack_overflow(int repro_mode) {
    stack_t ss = { .ss_sp = alt_buf, .ss_size = sizeof alt_buf, .ss_flags = 0 };
    if (sigaltstack(&ss, NULL) != 0) {
        perror("sigaltstack");
        exit(1);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_stack_segv;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGSEGV, &sa, NULL);

    stack_depth = 0;
    saw_sig = 0;
    saw_on_alt = 0;
    if (!sigsetjmp(jump_env, 1)) {
        volatile int r = down(1);
        (void)r;
        puts("stack overflow: no fault");
        exit(1);
    }
    if (repro_mode) {
        printf("recovered after %d calls\n", stack_depth);
        return;
    }
    printf("stack overflow: recovered=1 sig=%d on_alt=%d deep=%d\n",
           saw_sig, saw_on_alt, stack_depth > 100 ? 1 : 0);

    // Without SA_ONSTACK, stack overflow cannot deliver the signal frame and must kill the child.
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = on_unexpected_segv;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &sa, NULL);
        volatile int r = down(1);
        (void)r;
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("stack overflow no altstack: signaled=%d sig=%d\n",
           WIFSIGNALED(status) ? 1 : 0, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

// --- 2. mprotect(PROT_READ) write barrier with full register + SIMD + flag verification ------

static unsigned char *wb_page;
static volatile int wb_faults;
static volatile int wb_regs_ok;
static volatile int wb_flags_ok;
static volatile int wb_simd_ok;
static volatile int wb_meta_ok;

extern char wb_store_pc[];

__attribute__((noinline)) static uint64_t wb_store_asm(void *page, uint64_t val, uint64_t *v_out) {
    uint64_t out_x21, out_x22, out_nzcv;
    __asm__ volatile(
        "mov x19, %[val]\n"
        "mov x20, %[page]\n"
        "mov x21, #0x3344\n"
        "movk x21, #0x1122, lsl #16\n"
        "mov x22, #0x7788\n"
        "movk x22, #0x5566, lsl #16\n"
        "mov x23, #0xbbaa\n"
        "mov x24, #0xddcc\n"
        "dup v0.2d, x21\n"
        "dup v8.2d, x22\n"
        "dup v31.2d, x19\n"
        // Set NZCV to N=0, Z=1, C=1, V=0 (0x60000000) via cmp x21, x21.
        "cmp x21, x21\n"
        ".globl wb_store_pc\n"
        "wb_store_pc:\n"
        "str x19, [x20, #24]\n"
        "mrs %[nzcv], nzcv\n"
        "mov %[o21], x21\n"
        "mov %[o22], x22\n"
        "str q0, [%[vout], #0]\n"
        "str q8, [%[vout], #16]\n"
        "str q31, [%[vout], #32]\n"
        : [o21] "=r"(out_x21), [o22] "=r"(out_x22), [nzcv] "=r"(out_nzcv)
        : [val] "r"(val), [page] "r"(page), [vout] "r"(v_out)
        : "x19", "x20", "x21", "x22", "x23", "x24", "v0", "v8", "v31", "cc", "memory");
    return (out_x21 == 0x11223344ULL && out_x22 == 0x55667788ULL && (out_nzcv & 0xf0000000ULL) == 0x60000000ULL)
               ? 1
               : 0;
}

static void on_wb_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    wb_faults++;
    uintptr_t want_addr = (uintptr_t)(wb_page + 24);
    wb_meta_ok = (sig == SIGSEGV && info->si_code == SEGV_ACCERR &&
                  (uintptr_t)info->si_addr == want_addr &&
                  (uintptr_t)uc->uc_mcontext.fault_address == want_addr &&
                  (uintptr_t)uc->uc_mcontext.pc == (uintptr_t)wb_store_pc)
                     ? 1
                     : 0;
    wb_regs_ok = (uc->uc_mcontext.regs[19] == 0x1122334455667788ULL &&
                  uc->uc_mcontext.regs[20] == (uintptr_t)wb_page &&
                  uc->uc_mcontext.regs[21] == 0x11223344ULL &&
                  uc->uc_mcontext.regs[22] == 0x55667788ULL &&
                  uc->uc_mcontext.regs[23] == 0xbbaaULL &&
                  uc->uc_mcontext.regs[24] == 0xddccULL)
                     ? 1
                     : 0;
    wb_flags_ok = ((uc->uc_mcontext.pstate & 0xf0000000ULL) == 0x60000000ULL) ? 1 : 0;

    struct fpsimd_context *fp = find_fpsimd(uc);
    if (fp) {
        uint64_t v0[2], v8[2], v31[2];
        memcpy(v0, &fp->vregs[0], 16);
        memcpy(v8, &fp->vregs[8], 16);
        memcpy(v31, &fp->vregs[31], 16);
        wb_simd_ok = (v0[0] == 0x11223344ULL && v0[1] == 0x11223344ULL &&
                      v8[0] == 0x55667788ULL && v8[1] == 0x55667788ULL &&
                      v31[0] == 0x1122334455667788ULL && v31[1] == 0x1122334455667788ULL)
                         ? 1
                         : 0;
    }
    mprotect(wb_page, page_size, PROT_READ | PROT_WRITE);
}

static void test_write_barrier(void) {
    wb_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (wb_page == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    *(uint64_t *)(wb_page + 24) = 0xaaaaaaaaaaaaULL;
    if (mprotect(wb_page, page_size, PROT_READ) != 0) {
        perror("mprotect");
        exit(1);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_wb_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    uint64_t v_out[6] = {0};
    uint64_t post_ok = wb_store_asm(wb_page, 0x1122334455667788ULL, v_out);
    uint64_t stored = *(uint64_t *)(wb_page + 24);
    int v_post_ok = (v_out[0] == 0x11223344ULL && v_out[2] == 0x55667788ULL &&
                     v_out[4] == 0x1122334455667788ULL);
    printf("write barrier: faults=%d meta=%d regs=%d flags=%d simd=%d post=%lu vpost=%d stored=%#llx\n",
           wb_faults, wb_meta_ok, wb_regs_ok, wb_flags_ok, wb_simd_ok,
           (unsigned long)post_ok, v_post_ok, (unsigned long long)stored);
    munmap(wb_page, page_size);
}

// --- 3. PROT_NONE guard page: skip (pc += 4) and redirect (mid-block resume) -----------------

extern char guard_load_pc[];
extern char guard_store_pc[];
extern char guard_redirect_target[];

__attribute__((noinline)) static uint64_t guard_skip_and_redirect(void *page) {
    uint64_t res;
    __asm__ volatile(
        "mov x0, #0\n"
        ".globl guard_load_pc\n"
        "guard_load_pc:\n"
        "ldr x0, [%[page], #16]\n"
        "add x0, x0, #0x100\n"
        ".globl guard_store_pc\n"
        "guard_store_pc:\n"
        "str x0, [%[page], #32]\n"
        "mov x0, #0xdead\n"
        ".globl guard_redirect_target\n"
        "guard_redirect_target:\n"
        "add %[res], x0, #5\n"
        : [res] "=r"(res)
        : [page] "r"(page)
        : "x0", "memory");
    return res;
}

static unsigned char *guard_page;
static volatile int guard_faults;
static volatile int guard_codes_ok;

static void on_guard_segv(int sig, siginfo_t *info, void *ctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)ctx;
    guard_faults++;
    if (uc->uc_mcontext.pc == (uintptr_t)guard_load_pc) {
        if (info->si_code == SEGV_ACCERR && (uintptr_t)info->si_addr == (uintptr_t)(guard_page + 16))
            guard_codes_ok++;
        uc->uc_mcontext.regs[0] = 0x4200;
        uc->uc_mcontext.pc += 4;
    } else if (uc->uc_mcontext.pc == (uintptr_t)guard_store_pc) {
        if (info->si_code == SEGV_ACCERR && (uintptr_t)info->si_addr == (uintptr_t)(guard_page + 32))
            guard_codes_ok++;
        uc->uc_mcontext.pc = (uintptr_t)guard_redirect_target;
    } else {
        _exit(99);
    }
}

static void test_guard_skip_redirect(void) {
    guard_page = mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard_page == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_guard_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    uint64_t got = guard_skip_and_redirect(guard_page);
    printf("guard skip+redirect: faults=%d codes_ok=%d got=%#llx\n",
           guard_faults, guard_codes_ok, (unsigned long long)got);
    munmap(guard_page, page_size);
}

// --- 4. Probing unmapped addresses (low & high above TASK_SIZE) ------------------------------

static void on_probe_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    saw_sig = sig;
    saw_code = info->si_code;
    saw_addr = (uintptr_t)info->si_addr;
    saw_far = (uintptr_t)uc->uc_mcontext.fault_address;
    saw_pc = (uintptr_t)uc->uc_mcontext.pc;
    siglongjmp(jump_env, 1);
}

__attribute__((noinline)) static uint64_t probe_load(volatile uint64_t *p) {
    return *p;
}

static void test_unmapped_probes(void) {
    unsigned char *two = mmap(NULL, page_size * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    unsigned char *unmapped = two + page_size;
    munmap(unmapped, page_size);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_probe_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    uintptr_t targets[2] = { (uintptr_t)(unmapped + 0x128), (uintptr_t)0xdeadbeef00000000ULL };
    for (int i = 0; i < 2; i++) {
        saw_sig = 0;
        saw_code = 0;
        saw_addr = 0;
        saw_far = 0;
        if (!sigsetjmp(jump_env, 1)) {
            volatile uint64_t v = probe_load((volatile uint64_t *)targets[i]);
            (void)v;
            printf("probe %d: no fault\n", i);
            exit(1);
        }
        printf("probe %d: sig=%d maperr=%d addr_ok=%d far_ok=%d\n",
               i, saw_sig, saw_code == SEGV_MAPERR ? 1 : 0,
               saw_addr == targets[i] ? 1 : 0, saw_far == targets[i] ? 1 : 0);
    }
    munmap(two, page_size);
}

// --- 5. Misaligned atomic -> SIGBUS (BUS_ADRALN) ---------------------------------------------

static void on_bus(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    saw_sig = sig;
    saw_code = info->si_code;
    saw_addr = (uintptr_t)info->si_addr;
    saw_far = (uintptr_t)uc->uc_mcontext.fault_address;
    siglongjmp(jump_env, 1);
}

__attribute__((noinline)) static uint64_t misaligned_exclusive(void *p) {
    uint64_t val = 0;
    uint32_t st = 0;
    __asm__ volatile(
        "ldxr %[val], [%[p]]\n"
        "stxr %w[st], %[val], [%[p]]\n"
        : [val] "=&r"(val), [st] "=&r"(st)
        : [p] "r"(p)
        : "memory");
    return val + st;
}

static void test_misaligned_atomic(void) {
    static _Alignas(16) unsigned char buf[32];
    // Cross a 16-byte boundary so `ldxr` alignment-faults even on FEAT_LSE2 CPUs.
    void *unaligned = buf + 15;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_bus;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, NULL);

    saw_sig = 0;
    saw_code = 0;
    saw_addr = 0;
    saw_far = 0;
    if (!sigsetjmp(jump_env, 1)) {
        volatile uint64_t v = misaligned_exclusive(unaligned);
        (void)v;
        puts("misaligned atomic: no fault");
        exit(1);
    }
    printf("misaligned atomic: sig=%d adraln=%d addr_ok=%d far_ok=%d\n",
           saw_sig, saw_code == BUS_ADRALN ? 1 : 0,
           saw_addr == (uintptr_t)unaligned ? 1 : 0,
           saw_far == (uintptr_t)unaligned ? 1 : 0);
}

// --- 6. Fault inside a hot register-heavy loop (exercises borrowing loops in own code) -------

static unsigned char *loop_page;
static volatile int loop_faults;

static void on_loop_segv(int sig, siginfo_t *info, void *ctx) {
    (void)sig;
    (void)info;
    (void)ctx;
    loop_faults++;
    mprotect(loop_page, page_size, PROT_READ | PROT_WRITE);
}

__attribute__((noinline)) static uint64_t hot_loop_with_fault(uint64_t *target, int n, int trigger) {
    uint64_t a = 1, b = 2, c = 3, d = 5, e = 7, f = 11, g = 13, h = 17;
    uint64_t k = 19, m = 23, p = 29, q = 31;
    for (int i = 0; i < n; i++) {
        a += (uint64_t)i * 3 + b;
        b ^= a >> 1;
        c += b + d;
        d ^= c >> 2;
        e += d + f;
        f ^= e >> 3;
        g += f + h;
        h ^= g >> 1;
        k += h + m;
        m ^= k >> 2;
        p += m + q;
        q ^= p >> 3;
        if (i == trigger) {
            *target = a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ k ^ m ^ p ^ q;
        }
    }
    return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ k ^ m ^ p ^ q;
}

static void test_hot_loop_fault(void) {
    loop_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (loop_page == MAP_FAILED) {
        perror("mmap");
        exit(1);
    }
    uint64_t expected_slot = 0;
    uint64_t expected_ret = hot_loop_with_fault(&expected_slot, 1000, 777);

    uint64_t *slot = (uint64_t *)(loop_page + 64);
    *slot = 0;
    mprotect(loop_page, page_size, PROT_READ);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_loop_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);

    loop_faults = 0;
    uint64_t got_ret = hot_loop_with_fault(slot, 1000, 777);
    printf("hot loop: faults=%d slot_ok=%d ret_ok=%d\n",
           loop_faults, *slot == expected_slot ? 1 : 0, got_ret == expected_ret ? 1 : 0);
    munmap(loop_page, page_size);
}

// --- 7. Fork after fault recovery (verifies replacement fiber unwinds/rewinds cleanly) -------

static void test_fork_after_recovery(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        _exit(42);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("fork after recovery: exited=%d code=%d\n",
           WIFEXITED(status) ? 1 : 0, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

int main(int argc, char **argv) {
    page_size = (size_t)sysconf(_SC_PAGESIZE);
    if (argc > 1 && strcmp(argv[1], "repro") == 0) {
        test_stack_overflow(1);
        return 0;
    }
    test_stack_overflow(0);
    test_write_barrier();
    test_guard_skip_redirect();
    test_unmapped_probes();
    test_misaligned_atomic();
    test_hot_loop_fault();
    test_fork_after_recovery();
    return 0;
}
