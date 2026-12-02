// A `linux/riscv64` program that does, in C, what the Go runtime needs from the kernel and the
// translator (`docs/arch-plan.md` M4-25): the counter CSRs (`cputicks` is `rdtime`), a load or
// store through a null pointer raised as a `SIGSEGV` a handler takes, with the registers as
// they were at the faulting instruction (Go's nil checks), a return to the instruction after
// a function's leading `nop` (Go's `goexit`), an epoll registration that outlives a forked
// child (`os/exec` reads its pipes through epoll), and `fallocate` (Go's linker).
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

#define CSR_READ(name)                                                                             \
    ({                                                                                             \
        unsigned long v_;                                                                          \
        __asm__ volatile("csrr %0, " #name : "=r"(v_));                                            \
        v_;                                                                                        \
    })

static unsigned long monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000000000UL + (unsigned long)ts.tv_nsec;
}

static void test_counters(void) {
    unsigned long before = monotonic_ns();
    unsigned long t = CSR_READ(time), c = CSR_READ(cycle), i = CSR_READ(instret);
    unsigned long after = monotonic_ns();
    // All three read the monotonic clock in nanoseconds (`docs/abi.md` section 12.5).
    printf("counters: in order %d, near the clock %d\n", before <= t && t <= c && c <= i && i <= after,
           t + 1000000000UL > before && after < t + 1000000000UL);
}

static sigjmp_buf env;
static volatile unsigned long fault_addr, fault_pc, fault_s2, fault_s3, expected_pc;
static volatile int fault_code;

static void on_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    fault_addr = (unsigned long)info->si_addr;
    fault_code = info->si_code;
    fault_pc = uc->uc_mcontext.__gregs[REG_PC];
    fault_s2 = uc->uc_mcontext.__gregs[18];
    fault_s3 = uc->uc_mcontext.__gregs[19];
    siglongjmp(env, 1);
}

__attribute__((noinline)) static long load(volatile long *p) { return *p; }
__attribute__((noinline)) static void store(volatile long *p, long v) { *p = v; }

// The registers at the fault: two set just before it, and the address of the instruction.
__attribute__((noinline)) static void fault_with_known_registers(void) {
    __asm__ volatile("la t2, 1f\n"
                     "sd t2, %0\n"
                     "li s2, 0x1234\n"
                     "li s3, 0x5678\n"
                     "li t0, 0\n"
                     "1: ld t1, 24(t0)\n"
                     : "=m"(expected_pc)
                     :
                     : "s2", "s3", "t0", "t1", "t2", "memory");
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
        printf("registers: addr %#lx s2 %#lx s3 %#lx pc %s\n", fault_addr, fault_s2, fault_s3,
               fault_pc == expected_pc ? "at the load" : "elsewhere");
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
// Uncompressed, as Go's code is: the `nop` is four bytes.
__asm__(".text\n"
        ".option push\n"
        ".option norvc\n"
        ".globl leading_nop\n"
        ".type leading_nop, @function\n"
        "leading_nop:\n"
        "  nop\n"
        "  li a0, 42\n"
        "  ret\n"
        ".size leading_nop, .-leading_nop\n"
        ".option pop\n");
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

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    test_counters();
    test_null();
    test_leading_nop();
    test_epoll_after_fork();
    test_fallocate();
    return 0;
}
