// A `linux/aarch64` program that does, in C, what the Go runtime needs from the kernel and
// the translator: the system counter (`cntvct_el0` and `cntfrq_el0`, which a vDSO reads the
// clock from), a load or store through a null pointer raised as a `SIGSEGV` a handler takes,
// with the registers as they were at the faulting instruction (Go's nil checks), a handler on
// the alternate stack that returns with the faulting code made to call a function (Go's
// `sigpanic`), a return to the instruction after a function's leading `nop` (Go's `goexit`),
// an epoll registration that outlives a forked child (`os/exec` reads its pipes through
// epoll), and `fallocate` (Go's linker).
//
// With the argument `skip` its `SIGSEGV` handler returns to the instruction after the one
// that faulted; with `retry` it fixes the faulting register and returns to the faulting
// instruction itself (`docs/abi.md` section 18.6).
//
// See README.md for how the binary was built.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define SYSREG_READ(name)                                                                          \
    ({                                                                                             \
        unsigned long v_;                                                                          \
        __asm__ volatile("mrs %0, " #name : "=r"(v_));                                             \
        v_;                                                                                        \
    })

static unsigned long monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000000000UL + (unsigned long)ts.tv_nsec;
}

static void test_counters(void) {
    unsigned long hz = SYSREG_READ(cntfrq_el0);
    unsigned long t0 = monotonic_ns();
    unsigned long c0 = SYSREG_READ(cntvct_el0), c1 = SYSREG_READ(cntvct_el0);
    unsigned long t1 = monotonic_ns();
    struct timespec nap = {0, 20000000};
    while (nanosleep(&nap, &nap) == -1 && errno == EINTR) {}
    unsigned long t2 = monotonic_ns();
    unsigned long c2 = SYSREG_READ(cntvct_el0);
    unsigned long t3 = monotonic_ns();
    // The counter ticks `cntfrq_el0` times a second and the clock is read from it, so the time
    // between two readings is the clock's, give or take a millisecond.
    unsigned long ns = hz ? (unsigned long)((__uint128_t)(c2 - c0) * 1000000000UL / hz) : 0;
    printf("counter: frequency set %d, in order %d, keeps the clock's time %d\n", hz != 0, c0 <= c1 && c1 < c2,
           ns + 1000000 >= t2 - t1 && ns <= t3 - t0 + 1000000);
}

static sigjmp_buf env;
static volatile unsigned long fault_addr, fault_far, fault_pc, fault_x19, fault_x20, expected_pc;
static volatile int fault_code;

static void on_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    fault_addr = (unsigned long)info->si_addr;
    fault_code = info->si_code;
    fault_far = uc->uc_mcontext.fault_address;
    fault_pc = uc->uc_mcontext.pc;
    fault_x19 = uc->uc_mcontext.regs[19];
    fault_x20 = uc->uc_mcontext.regs[20];
    siglongjmp(env, 1);
}

__attribute__((noinline)) static long load(volatile long *p) { return *p; }
__attribute__((noinline)) static void store(volatile long *p, long v) { *p = v; }

// The registers at the fault: two set just before it, and the address of the instruction.
__attribute__((noinline)) static void fault_with_known_registers(void) {
    __asm__ volatile("adr x11, 1f\n"
                     "str x11, %0\n"
                     "mov x19, #0x1234\n"
                     "mov x20, #0x5678\n"
                     "mov x9, #0\n"
                     "1: ldr x10, [x9, #24]\n"
                     : "=m"(expected_pc)
                     :
                     : "x9", "x10", "x11", "x19", "x20", "memory");
}

// What Go's handler does with a nil dereference (`preparePanic` in `runtime/signal_arm64.go`).
// It does not jump out of the handler. It makes the faulting function look as if it had
// called `sigpanic`: it pushes the link register, sets it to the faulting instruction, puts
// what it wants in `x28` and `pc`, and returns.
static volatile unsigned long fault_sp, fault_lr;
unsigned long panic_regs[4];

// The stand-in for `sigpanic`. Stores `x30`, `x28`, `sp` and the word at `sp` as it finds
// them, then goes to C.
void sigpanic_entry(void);
__asm__(".text\n"
        ".globl sigpanic_entry\n"
        ".type sigpanic_entry, %function\n"
        "sigpanic_entry:\n"
        "  adrp x9, panic_regs\n"
        "  add x9, x9, :lo12:panic_regs\n"
        "  str x30, [x9]\n"
        "  str x28, [x9, #8]\n"
        "  mov x10, sp\n"
        "  str x10, [x9, #16]\n"
        "  ldr x10, [sp]\n"
        "  str x10, [x9, #24]\n"
        "  b sigpanic_landed\n"
        ".size sigpanic_entry, .-sigpanic_entry\n");

// Not in a handler any more: the handler returned.
void sigpanic_landed(void) { siglongjmp(env, 2); }

static void on_segv_go(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    fault_addr = (unsigned long)info->si_addr;
    fault_pc = uc->uc_mcontext.pc;
    fault_sp = uc->uc_mcontext.sp;
    fault_lr = uc->uc_mcontext.regs[30];
    uc->uc_mcontext.sp -= 16;
    *(unsigned long *)uc->uc_mcontext.sp = uc->uc_mcontext.regs[30];
    uc->uc_mcontext.regs[30] = uc->uc_mcontext.pc;
    uc->uc_mcontext.regs[28] = 0x60;
    uc->uc_mcontext.pc = (unsigned long)sigpanic_entry;
}

__attribute__((noinline)) static void fault_for_sigpanic(void) {
    __asm__ volatile("adr x11, 1f\n"
                     "str x11, %0\n"
                     "mov x9, #0\n"
                     "1: ldr x10, [x9, #32]\n"
                     : "=m"(expected_pc)
                     :
                     : "x9", "x10", "x11", "x28", "x30", "memory");
}

static char alt_stack[32768];

static void test_sigpanic(void) {
    struct sigaction sa;
    stack_t ss = {.ss_sp = alt_stack, .ss_size = sizeof alt_stack, .ss_flags = 0};
    sigset_t now;
    sigaltstack(&ss, 0);
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv_go;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    sigaction(SIGSEGV, &sa, 0);
    if (!sigsetjmp(env, 1)) {
        fault_for_sigpanic();
        puts("sigpanic: no fault");
    } else {
        sigprocmask(SIG_BLOCK, 0, &now);
        printf("sigpanic: addr %#lx, entered with x30 %s, x28 %#lx, sp %s, the old x30 %s; SIGSEGV blocked %d\n", fault_addr,
               panic_regs[0] == expected_pc && fault_pc == expected_pc ? "at the load" : "elsewhere", panic_regs[1],
               panic_regs[2] == fault_sp - 16 ? "16 lower" : "elsewhere", panic_regs[3] == fault_lr ? "pushed" : "lost",
               sigismember(&now, SIGSEGV));
    }
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, 0);
    signal(SIGSEGV, SIG_DFL);
}

// For `skip`: a load and a store through a null pointer that the handler steps over. It sets
// the register the load was to set, moves `pc` to the next instruction and returns.
//
// skip_faults() -> what the load "read", plus one for the store.
long skip_faults(void);
__asm__(".text\n"
        ".globl skip_faults\n"
        ".type skip_faults, %function\n"
        "skip_faults:\n"
        "  mov x9, #0\n"
        "  mov x10, #1\n"
        "  ldr x10, [x9, #40]\n"
        "  str x10, [x9, #48]\n"
        "  mov x0, x10\n"
        "  ret\n"
        ".size skip_faults, .-skip_faults\n");

static volatile unsigned long skipped, skip_pcs_right, skip_addrs[2];

static void on_segv_skip(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    unsigned long n = skipped++;
    (void)sig;
    if (n >= 2) _exit(3);
    skip_addrs[n] = (unsigned long)info->si_addr;
    // The third and fourth instructions of the function, with `x9` and `x10` as they were.
    skip_pcs_right += uc->uc_mcontext.pc == (unsigned long)skip_faults + 8 + 4 * n && uc->uc_mcontext.regs[9] == 0
                      && uc->uc_mcontext.regs[10] == (n == 0 ? 1 : 0x776);
    uc->uc_mcontext.regs[10] = 0x776 + n;
    uc->uc_mcontext.pc += 4;
}

// On Linux this prints
// `skipped: 2 faults at 0x28 and 0x30, pc and registers right 2, returned 0x777`.
static void test_skip(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv_skip;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    puts("about to skip");
    long got = skip_faults();
    printf("skipped: %lu faults at %#lx and %#lx, pc and registers right %lu, returned %#lx\n", skipped, skip_addrs[0],
           skip_addrs[1], skip_pcs_right, got);
}

// For `retry`: a load and a store through a null pointer in the middle of a block. The
// handler fixes `x9` to point at `retry_buf` and returns with `pc` unchanged so the faulting
// instruction runs again. Condition flags (`eq`) set before the first fault must survive.
long retry_faults(void);
__asm__(".text\n"
        ".globl retry_faults\n"
        ".type retry_faults, %function\n"
        "retry_faults:\n"
        "  mov x9, #0\n"
        "  mov x11, #0x33\n"
        "  cmp x11, #0x33\n"
        "  ldr x10, [x9, #16]\n"
        "  csel x12, x10, xzr, eq\n"
        "  mov x9, #0\n"
        "  add x10, x12, x11\n"
        "  str x10, [x9, #24]\n"
        "  mov x0, x10\n"
        "  ret\n"
        ".size retry_faults, .-retry_faults\n");

static long retry_buf[4];
static volatile unsigned long retried, retry_pcs_right, retry_addrs[2];

static void on_segv_retry(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    unsigned long n = retried++;
    (void)sig;
    if (n >= 2) _exit(3);
    retry_addrs[n] = (unsigned long)info->si_addr;
    unsigned long want_pc = (unsigned long)retry_faults + (n == 0 ? 12 : 28);
    unsigned long regs_ok = uc->uc_mcontext.pc == want_pc && uc->uc_mcontext.regs[9] == 0
                            && (n == 0 ? uc->uc_mcontext.regs[11] == 0x33 : uc->uc_mcontext.regs[10] == 0x5533);
    retry_pcs_right += regs_ok;
    uc->uc_mcontext.regs[9] = (unsigned long)retry_buf;
}

static int resethand_pipe[2];
static void on_segv_resethand(int sig, siginfo_t *info, void *ctx) {
    (void)sig;
    (void)info;
    (void)ctx;
    char b = 'R';
    write(resethand_pipe[1], &b, 1);
}

static void test_retry(void) {
    retry_buf[2] = 0x5500;
    retry_buf[3] = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv_retry;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    long got = retry_faults();
    printf("retried: %lu faults at %#lx and %#lx, pc and registers right %lu, returned %#lx, stored %#lx\n", retried,
           retry_addrs[0], retry_addrs[1], retry_pcs_right, got, (unsigned long)retry_buf[3]);

    // Returning to the faulting instruction without fixing it under SA_RESETHAND runs the
    // handler once and then ends the process with SIGSEGV.
    pipe(resethand_pipe);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(resethand_pipe[0]);
        memset(&sa, 0, sizeof sa);
        sa.sa_sigaction = on_segv_resethand;
        sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
        sigaction(SIGSEGV, &sa, 0);
        retry_faults();
        _exit(0);
    }
    close(resethand_pipe[1]);
    char mark = 0;
    ssize_t n = read(resethand_pipe[0], &mark, 1);
    close(resethand_pipe[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("resethand: ran %d, signaled %d, signal %d\n", n == 1 && mark == 'R', WIFSIGNALED(status),
           WIFSIGNALED(status) ? WTERMSIG(status) : 0);
}

// More than 256 accesses, each through a pointer just loaded, with many values live across
// them: the translator stores registers on the normal path in a function like this
// (`flow::choose_syncs`). The last pointer is null.
#define N_PTRS 320
static volatile long cells[N_PTRS];
static volatile long *volatile ptrs[N_PTRS];
static volatile int reached;

#define STEP(k)                                                                                    \
    acc[(k) % 12] += *ptrs[k] * ((k) + 1);                                                         \
    reached = (k);
#define STEP8(k) STEP(k) STEP(k + 1) STEP(k + 2) STEP(k + 3) STEP(k + 4) STEP(k + 5) STEP(k + 6) STEP(k + 7)
#define STEP64(k) STEP8(k) STEP8(k + 8) STEP8(k + 16) STEP8(k + 24) STEP8(k + 32) STEP8(k + 40) STEP8(k + 48) STEP8(k + 56)

__attribute__((noinline)) static long many_sites(void) {
    long acc[12] = {0};
    STEP64(0) STEP64(64) STEP64(128) STEP64(192) STEP64(256)
    long sum = 0;
    for (int i = 0; i < 12; i++) sum += acc[i];
    return sum;
}

static void test_null(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);

    if (!sigsetjmp(env, 1)) {
        load((volatile long *)8);
        puts("load: no fault");
    } else {
        printf("load: addr %#lx code %d\n", fault_addr, fault_code);
    }
    if (!sigsetjmp(env, 1)) {
        store((volatile long *)0x100, 1);
        puts("store: no fault");
    } else {
        printf("store: addr %#lx code %d\n", fault_addr, fault_code);
    }
    if (!sigsetjmp(env, 1)) {
        fault_with_known_registers();
        puts("registers: no fault");
    } else {
        printf("registers: addr %#lx x19 %#lx x20 %#lx pc %s, fault_address %s\n", fault_addr, fault_x19, fault_x20,
               fault_pc == expected_pc ? "at the load" : "elsewhere", fault_far == fault_addr ? "the same" : "another");
    }

    for (int i = 0; i < N_PTRS; i++) {
        cells[i] = i;
        ptrs[i] = &cells[i];
    }
    printf("many sites: %ld\n", many_sites());
    ptrs[N_PTRS - 1] = 0;
    if (!sigsetjmp(env, 1)) {
        many_sites();
        puts("many sites: no fault");
    } else {
        printf("many sites: fault after %d, addr %#lx\n", reached, fault_addr);
    }
    // Faults again and again in the same place recover each time.
    int recovered = 0;
    for (int i = 0; i < 100; i++) {
        if (sigsetjmp(env, 1)) recovered++;
        else load((volatile long *)16);
    }
    printf("repeated: %d\n", recovered);

    // Without a handler the fault ends the process.
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        load((volatile long *)16);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("no handler: signaled %d, signal %d\n", WIFSIGNALED(status), WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    signal(SIGSEGV, SIG_DFL);
}

// A function whose first instruction is a `nop`. Go starts every goroutine with `goexit + 4`
// as its return address, so returning lands on the instruction after the `nop`.
__asm__(".text\n"
        ".globl leading_nop\n"
        ".type leading_nop, %function\n"
        "leading_nop:\n"
        "  nop\n"
        "  mov x0, #42\n"
        "  ret\n"
        ".size leading_nop, .-leading_nop\n");
long leading_nop(void);

static void test_leading_nop(void) {
    // The address is computed at run time, as Go's is: no code pointer to the second
    // instruction appears anywhere in the program.
    static long (*volatile entry)(void) = leading_nop;
    volatile uintptr_t step = 4;
    long (*after_nop)(void) = (long (*)(void))((uintptr_t)entry + step);
    printf("after the leading nop: %ld, from the start: %ld\n", after_nop(), entry());
}

static void test_epoll_after_fork(void) {
    int fds[2];
    pipe2(fds, O_CLOEXEC);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 7};
    epoll_ctl(ep, EPOLL_CTL_ADD, fds[0], &ev);
    // The child closes every descriptor it inherited, the epoll one and the pipe's included,
    // when it exits. The registration belongs to the open file description, which the parent
    // still holds.
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    waitpid(pid, 0, 0);
    write(fds[1], "x", 1);
    struct epoll_event got;
    int n = epoll_wait(ep, &got, 1, 2000);
    printf("epoll after a child exits: %d event, data %llu\n", n, n == 1 ? (unsigned long long)got.data.u64 : 0ULL);
    close(ep);
    close(fds[0]);
    close(fds[1]);
}

static void test_fallocate(void) {
    int fd = open("/tmp/goruntime.fallocate", O_RDWR | O_CREAT | O_TRUNC, 0600);
    struct stat st;
    int r = fallocate(fd, 0, 0, 5000);
    fstat(fd, &st);
    printf("fallocate: %d, size %lld\n", r, (long long)st.st_size);
    r = fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 9000);
    fstat(fd, &st);
    printf("fallocate keep size: %d, size %lld\n", r, (long long)st.st_size);
    r = fallocate(fd, 0, 0, 100);
    fstat(fd, &st);
    printf("fallocate inside: %d, size %lld\n", r, (long long)st.st_size);
    int fds[2];
    pipe(fds);
    r = fallocate(fds[1], 0, 0, 10);
    printf("fallocate on a pipe: %d, %s\n", r, r == -1 && errno == ESPIPE ? "ESPIPE" : "other");
    close(fd);
    unlink("/tmp/goruntime.fallocate");
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "skip")) {
        test_skip();
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "retry")) {
        test_retry();
        return 0;
    }
    test_counters();
    test_null();
    test_sigpanic();
    test_leading_nop();
    test_epoll_after_fork();
    test_fallocate();
    return 0;
}
