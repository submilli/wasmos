// A `linux/aarch64` program whose signal handlers run (`docs/abi.md` section 18.6): the
// handler's three arguments and its `ucontext`, the frame record above the signal frame, the
// `fpsimd_context` record of the frame, masks, nesting, `sigaltstack`, `siglongjmp`, a
// handler that is only the `rt_sigreturn` system call, a handler that interrupts a sleep, a
// blocked `read` (with and without `SA_RESTART`), a loop and a chain of tail calls that make
// no system call, `fork` in a handler, and handlers that edit the saved registers the way
// the Go runtime preempts a goroutine: one sends the interrupted code through a function
// that returns to where it was, with every register as it was, and one sends it somewhere
// else for good.
//
// Output goes through write() only: stdio is not safe in a handler that may have interrupted
// it. A signal that has to arrive while this process is busy is sent by a child process.
// See README.md for how the binary was built.
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static void say(const char *s) { write(1, s, strlen(s)); }

// Prints "label value\n".
static void sayn(const char *label, long v) {
    char buf[32];
    int i = 30;
    int neg = v < 0;
    unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
    buf[31] = '\n';
    do {
        buf[i--] = (char)('0' + u % 10);
        u /= 10;
    } while (u);
    if (neg) buf[i--] = '-';
    say(label);
    say(" ");
    write(1, buf + i + 1, (size_t)(31 - i));
}

static int blocked(int sig) {
    sigset_t cur;
    sigprocmask(SIG_BLOCK, 0, &cur);
    return sigismember(&cur, sig);
}

static void nap(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static void reap(pid_t pid) {
    int status;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
}

// Starts a process that sends `sig` to this one in `ms` milliseconds.
static pid_t send_later(int sig, long ms) {
    pid_t target = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        nap(ms);
        kill(target, sig);
        _exit(0);
    }
    return pid;
}

static void install(int sig, void (*handler)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    sa.sa_flags = flags;
    sigaction(sig, &sa, 0);
}

static volatile sig_atomic_t hits;

static void count(int sig) {
    (void)sig;
    hits++;
}

// --- the three arguments ---

// The first record of `uc_mcontext.__reserved`.
static struct fpsimd_context *fpsimd_of(ucontext_t *uc) {
    return (struct fpsimd_context *)uc->uc_mcontext.__reserved;
}

static void describe(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    char here;
    uintptr_t sp = uc->uc_mcontext.sp;
    // This function's frame record. The one it links to is the record Linux pushes above the
    // signal frame: the interrupted code's `x29` and the address it was at.
    uintptr_t *mine = __builtin_frame_address(0);
    uintptr_t *record = (uintptr_t *)mine[0];
    struct fpsimd_context *fp = fpsimd_of(uc);
    // The records of the reserved area, each a magic number and a size, end with one of zeros.
    struct _aarch64_ctx *rec = &fp->head;
    int records = 0;
    while (rec->magic != 0 && rec->size >= sizeof *rec && records < 16) {
        rec = (struct _aarch64_ctx *)((char *)rec + rec->size);
        records++;
    }
    sayn("handler got signal", sig);
    sayn("siginfo names it", si->si_signo == sig);
    sayn("sent with tkill", si->si_code == SI_TKILL);
    sayn("sent by us", si->si_pid == getpid());
    sayn("ucontext follows the siginfo", (uintptr_t)uc == (uintptr_t)si + sizeof(siginfo_t));
    sayn("saved sp is just above the handler", sp > (uintptr_t)&here && sp - (uintptr_t)&here < 8192);
    sayn("saved pc is set", uc->uc_mcontext.pc != 0);
    sayn("frame record is above the frame", (uintptr_t)record >= (uintptr_t)(uc + 1) && (uintptr_t)record < sp);
    sayn("frame record holds x29 and x30", record[0] == uc->uc_mcontext.regs[29] && record[1] == uc->uc_mcontext.regs[30]);
    sayn("fpsimd record leads the reserved area", fp->head.magic == FPSIMD_MAGIC && fp->head.size == sizeof *fp);
    sayn("a record of zeros ends the list", records >= 1 && records < 16 && rec->magic == 0 && rec->size == 0);
    // The alternate stack as `sigaltstack` set it: never, so zeros, though `sigaltstack`
    // would report `SS_DISABLE`.
    sayn("no alternate stack was ever set", uc->uc_stack.ss_sp == 0 && uc->uc_stack.ss_flags == 0 && uc->uc_stack.ss_size == 0);
}

static void test_arguments(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = describe;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    say("raise returned\n");
}

// --- the SIMD registers, `fpsr`, `fpcr` and the flags in the context ---

struct fp_probe {
    __uint128_t v[3]; // v16, v17 and v18
    uint64_t fpsr, fpcr, nzcv;
};

// Loads the registers from `io`, sends `sig` to this process with a raw `kill`, and stores
// the registers back. Nothing but the handler runs in between, and only the handler's edits
// of its `ucontext` may show: Linux keeps every register but `x0` across a system call.
long fp_probe(struct fp_probe *io, long sig);
__asm__(".text\n"
        ".globl fp_probe\n"
        ".type fp_probe,%function\n"
        "fp_probe:\n"
        "  ldp q16, q17, [x0]\n"
        "  ldr q18, [x0, #32]\n"
        "  ldr x9, [x0, #48]\n"
        "  msr fpsr, x9\n"
        "  ldr x9, [x0, #56]\n"
        "  msr fpcr, x9\n"
        "  mov x10, x0\n"
        "  mov x11, x1\n"
        "  mov x8, #172\n" // getpid
        "  svc #0\n"
        "  mov x1, x11\n"
        "  ldr x9, [x10, #64]\n"
        "  msr nzcv, x9\n"
        "  mov x8, #129\n" // kill
        "  svc #0\n"
        "  mrs x9, nzcv\n"
        "  str x9, [x10, #64]\n"
        "  mrs x9, fpsr\n"
        "  str x9, [x10, #48]\n"
        "  mrs x9, fpcr\n"
        "  str x9, [x10, #56]\n"
        "  stp q16, q17, [x10]\n"
        "  str q18, [x10, #32]\n"
        "  msr fpcr, xzr\n"
        "  msr fpsr, xzr\n"
        "  ret\n"
        ".size fp_probe, .-fp_probe\n");

#define QC (1UL << 27)
#define IXC (1UL << 4)
#define IOC (1UL << 0)
#define FZ (1UL << 24)
#define DN (1UL << 25)
#define FLAGS 0xf0000000UL

static __uint128_t wide(uint64_t hi, uint64_t lo) { return (__uint128_t)hi << 64 | lo; }

static struct fp_probe probe_in;

static void fp_edit(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    struct fpsimd_context *fp = fpsimd_of(uc);
    (void)sig;
    (void)si;
    sayn("context holds v16 to v18", fp->vregs[16] == probe_in.v[0] && fp->vregs[17] == probe_in.v[1] && fp->vregs[18] == probe_in.v[2]);
    sayn("context holds fpsr", fp->fpsr == probe_in.fpsr);
    sayn("context holds fpcr", fp->fpcr == probe_in.fpcr);
    sayn("context holds the flags", (uc->uc_mcontext.pstate & FLAGS) == probe_in.nzcv);
    // What the handler does to the registers themselves is gone when it returns.
    __asm__ volatile("movi v16.16b, #0x55\n"
                     "movi v17.16b, #0x66\n"
                     "movi v18.16b, #0x77\n"
                     "msr fpsr, xzr\n"
                     "cmp xzr, xzr"
                     : : : "v16", "v17", "v18", "cc");
    // What it does to the context is not.
    fp->vregs[17] = wide(0x0123456789abcdefUL, 0xfedcba9876543210UL);
    fp->fpsr = QC | IOC;
    fp->fpcr = DN;
    uc->uc_mcontext.pstate = (uc->uc_mcontext.pstate & ~FLAGS) | 0x90000000UL;
}

static void test_fpsimd(void) {
    struct sigaction sa;
    struct fp_probe io;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fp_edit;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    memset(&io, 0, sizeof io);
    io.v[0] = wide(0x1111111111111111UL, 0x2222222222222222UL);
    io.v[1] = wide(0x3333333333333333UL, 0x4444444444444444UL);
    io.v[2] = wide(0x8000000000000001UL, 0x7ff8000000000000UL);
    io.fpsr = QC | IXC;
    io.fpcr = FZ;
    io.nzcv = 0x60000000UL;
    probe_in = io;
    sayn("kill", fp_probe(&io, SIGUSR1));
    sayn("v16 and v18 as before", io.v[0] == probe_in.v[0] && io.v[2] == probe_in.v[2]);
    sayn("v17 is what the handler stored", io.v[1] == wide(0x0123456789abcdefUL, 0xfedcba9876543210UL));
    sayn("fpsr is what the handler stored", io.fpsr == (QC | IOC));
    sayn("fpcr is what the handler stored", io.fpcr == DN);
    sayn("flags are what the handler stored", io.nzcv == 0x90000000UL);
}

// --- a handler that is only the system call ---

int bare_hits;

// Counts and issues `rt_sigreturn` itself, with `sp` where the kernel left it: what the
// restorer of a libc is, and the whole of a handler here.
void bare_handler(int sig);
__asm__(".text\n"
        ".globl bare_handler\n"
        ".type bare_handler,%function\n"
        "bare_handler:\n"
        "  adrp x9, bare_hits\n"
        "  ldr w10, [x9, :lo12:bare_hits]\n"
        "  add w10, w10, w0\n"
        "  str w10, [x9, :lo12:bare_hits]\n"
        "  mov x8, #139\n" // rt_sigreturn
        "  svc #0\n"
        ".size bare_handler, .-bare_handler\n");

static void test_bare_sigreturn(void) {
    install(SIGUSR2, bare_handler, 0);
    raise(SIGUSR2);
    raise(SIGUSR2);
    sayn("a handler that ends in rt_sigreturn ran twice", bare_hits == 2 * SIGUSR2);
    sayn("USR2 blocked", blocked(SIGUSR2));
}

// --- masks, and what sigaction reports back ---

static void masked(int sig) {
    (void)sig;
    sayn("in handler: USR1 blocked", blocked(SIGUSR1));
    sayn("in handler: USR2 blocked by sa_mask", blocked(SIGUSR2));
    sayn("in handler: TERM blocked", blocked(SIGTERM));
}

static void test_masks(void) {
    struct sigaction sa, old;
    sigset_t set, pending;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = masked;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    sigaction(SIGUSR1, &sa, 0);

    memset(&old, 0xff, sizeof old);
    sigaction(SIGUSR1, 0, &old);
    sayn("sigaction reports the handler", old.sa_handler == masked);
    sayn("sigaction reports the mask", sigismember(&old.sa_mask, SIGUSR2) && !sigismember(&old.sa_mask, SIGTERM));
    sayn("sigaction reports the flags", (old.sa_flags & (SA_RESTART | SA_SIGINFO)) == SA_RESTART);

    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, 0);
    raise(SIGUSR1);
    sigpending(&pending);
    sayn("blocked signal is pending", sigismember(&pending, SIGUSR1));
    sigprocmask(SIG_UNBLOCK, &set, 0);
    sayn("after: USR1 blocked", blocked(SIGUSR1));
    sayn("after: USR2 blocked", blocked(SIGUSR2));
}

// --- a handler that changes the mask it returns to ---

static void block_usr2_on_return(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    (void)si;
    sigaddset(&uc->uc_sigmask, SIGUSR2);
}

static void test_returned_mask(void) {
    struct sigaction sa;
    sigset_t set;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = block_usr2_on_return;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    sayn("handler left USR2 blocked", blocked(SIGUSR2));
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_UNBLOCK, &set, 0);
}

// --- a handler interrupted by another ---

static void inner(int sig) {
    (void)sig;
    say("  inner handler\n");
}

static void outer(int sig) {
    (void)sig;
    say("outer handler begins\n");
    raise(SIGUSR2);
    say("outer handler ends\n");
}

static void test_nested(void) {
    install(SIGUSR1, outer, 0);
    install(SIGUSR2, inner, 0);
    raise(SIGUSR1);
}

// --- the alternate stack ---

static char alt[16384];

static int on_alt(void *p) { return (char *)p >= alt && (char *)p < alt + sizeof alt; }

static void plain(int sig) {
    char here;
    (void)sig;
    sayn("plain handler on the alternate stack", on_alt(&here));
}

static void on_stack(int sig) {
    char here;
    stack_t cur, try;
    (void)sig;
    sayn("SA_ONSTACK handler on the alternate stack", on_alt(&here));
    sigaltstack(0, &cur);
    sayn("kernel says on the stack", (cur.ss_flags & SS_ONSTACK) != 0);
    try.ss_sp = alt;
    try.ss_size = sizeof alt;
    try.ss_flags = 0;
    sayn("changing it fails", sigaltstack(&try, 0) == -1 && errno == EPERM);
    // A handler without SA_ONSTACK that interrupts this one stays on this stack.
    raise(SIGUSR2);
}

static char alt2[16384];
static stack_t frame_stack, next_stack;
static int set_in_handler;

// Keeps the `uc_stack` of its frame, then changes the stack: in the `ucontext`, which the
// return from the handler applies, or with `sigaltstack`, which that return undoes.
static void change_stack(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    (void)si;
    frame_stack = uc->uc_stack;
    if (set_in_handler) {
        sigaltstack(&next_stack, 0);
    } else {
        uc->uc_stack = next_stack;
    }
}

static stack_t inner_stack;

// Runs on the alternate stack and has a handler that changes the stack interrupt it.
static void interrupted_on_stack(int sig) {
    (void)sig;
    raise(SIGUSR2);
    sigaltstack(0, &inner_stack);
}

static int is_stack(stack_t s, void *sp, size_t size, int flags) {
    return s.ss_sp == sp && s.ss_size == size && s.ss_flags == flags;
}

static void test_altstack(void) {
    stack_t ss, cur;
    struct sigaction sa;
    ss.ss_sp = alt;
    ss.ss_size = sizeof alt;
    ss.ss_flags = 0;
    sayn("sigaltstack", sigaltstack(&ss, 0));
    install(SIGUSR2, plain, 0);
    raise(SIGUSR2);
    install(SIGUSR1, on_stack, SA_ONSTACK);
    raise(SIGUSR1);
    sigaltstack(0, &cur);
    sayn("after: on the stack", (cur.ss_flags & SS_ONSTACK) != 0);

    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = change_stack;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    next_stack.ss_sp = alt2;
    next_stack.ss_size = sizeof alt2;
    next_stack.ss_flags = 0;
    raise(SIGUSR1);
    sayn("the frame holds the stack as it was set", is_stack(frame_stack, alt, sizeof alt, 0));
    sigaltstack(0, &cur);
    sayn("the return set the stack the handler put in its context", is_stack(cur, alt2, sizeof alt2, 0));
    set_in_handler = 1;
    next_stack.ss_sp = alt;
    raise(SIGUSR1);
    sigaltstack(0, &cur);
    sayn("and undid a sigaltstack in the handler", is_stack(cur, alt2, sizeof alt2, 0));
    // A handler on the alternate stack can change it for code that is not on it.
    set_in_handler = 0;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGUSR1, &sa, 0);
    raise(SIGUSR1);
    sigaltstack(0, &cur);
    sayn("a handler on the stack changed it for the code it returned to", is_stack(frame_stack, alt2, sizeof alt2, 0) && is_stack(cur, alt, sizeof alt2, 0));
    // But not for a handler on the stack that it interrupted.
    sigaction(SIGUSR2, &sa, 0);
    install(SIGUSR1, interrupted_on_stack, SA_ONSTACK);
    next_stack.ss_sp = alt2;
    raise(SIGUSR1);
    sayn("but not for a handler on the stack it interrupted", is_stack(inner_stack, alt, sizeof alt2, SS_ONSTACK));

    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, 0);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    next_stack.ss_sp = 0;
    next_stack.ss_size = 0;
    next_stack.ss_flags = SS_DISABLE;
    raise(SIGUSR1);
    sayn("a disabled stack is SS_DISABLE in the frame", is_stack(frame_stack, 0, 0, SS_DISABLE));
}

// --- leaving a handler with siglongjmp ---

static sigjmp_buf env;
static volatile unsigned long spins;

static void jump(int sig) { siglongjmp(env, sig); }

static void test_siglongjmp(void) {
    volatile pid_t child = 0;
    int r;
    install(SIGUSR1, jump, 0);
    install(SIGUSR2, jump, 0);
    r = sigsetjmp(env, 1);
    if (r == 0) {
        raise(SIGUSR1);
        say("not reached\n");
    }
    sayn("jumped out of a handler with", r);
    sayn("USR1 blocked", blocked(SIGUSR1));

    // Out of a loop that makes no system call: nothing is left of the interrupted frames.
    r = sigsetjmp(env, 1);
    if (r == 0) {
        child = send_later(SIGUSR2, 50);
        for (;;) spins++;
    }
    reap(child);
    sayn("jumped out of a loop with", r);
    sayn("USR2 blocked", blocked(SIGUSR2));
}

// --- a handler interrupts a sleep ---

static void test_sleep(void) {
    struct timespec ts = {5, 0}, before, after;
    pid_t child;
    int r, e;
    install(SIGUSR1, count, 0);
    hits = 0;
    clock_gettime(CLOCK_MONOTONIC, &before);
    child = send_later(SIGUSR1, 50);
    r = nanosleep(&ts, 0);
    e = errno;
    clock_gettime(CLOCK_MONOTONIC, &after);
    reap(child);
    sayn("sleep failed with EINTR", r == -1 && e == EINTR);
    sayn("handler ran", hits);
    sayn("woke early", after.tv_sec - before.tv_sec < 4);
}

// --- a handler interrupts a blocked read ---

// `read` with the number loaded right before the `svc`: a system call the translator knows
// by name. musl's own `read` goes through its cancellation-point wrapper, which takes the
// number as an argument.
static long read_inline(int fd, void *buf, size_t n) {
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)n;
    register long x8 __asm__("x8") = SYS_read;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static void test_read(const char *label, int flags, int inline_call) {
    int p[2];
    char c = 0;
    long r;
    pid_t target = getpid(), child;
    pipe(p);
    install(SIGUSR1, count, flags);
    hits = 0;
    child = fork();
    if (child == 0) {
        close(p[0]);
        nap(50);
        kill(target, SIGUSR1);
        nap(50);
        write(p[1], "x", 1);
        _exit(0);
    }
    close(p[1]);
    r = inline_call ? read_inline(p[0], &c, 1) : read(p[0], &c, 1);
    say(label);
    if (r == 1) {
        sayn(": read restarted and got", c);
    } else {
        sayn(": read failed with EINTR", inline_call ? r == -EINTR : r == -1 && errno == EINTR);
        sayn("  the next read gets", read(p[0], &c, 1) == 1 ? c : -1);
    }
    sayn("  handler ran", hits);
    close(p[0]);
    reap(child);
}

// --- a handler interrupts a loop that makes no system call ---

static volatile sig_atomic_t stop;

// Works in the registers the interrupted loop keeps its values in.
static void stopper(int sig) {
    volatile double d = 1.5;
    volatile long n = 77;
    (void)sig;
    for (int i = 0; i < 100; i++) {
        d = d * 1.25 + (double)n;
        n = n * 3 + i;
    }
    stop = 1;
}

static void test_loop(void) {
    unsigned long i = 0, a = 1, x = 88172645463325252UL;
    unsigned long a2 = 1, x2 = 88172645463325252UL;
    double f = 0.0, f2 = 0.0;
    pid_t child;
    install(SIGUSR1, stopper, 0);
    stop = 0;
    child = send_later(SIGUSR1, 50);
    while (!stop) {
        i++;
        a = a * 31 + i;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        f += 0.5;
    }
    reap(child);
    sayn("loop interrupted", i > 0);
    for (unsigned long k = 1; k <= i; k++) {
        a2 = a2 * 31 + k;
        x2 ^= x2 << 13;
        x2 ^= x2 >> 7;
        x2 ^= x2 << 17;
        f2 += 0.5;
    }
    sayn("its registers survived", a == a2 && x == x2 && f == f2);
}

// --- a handler interrupts a chain of tail calls ---

// Each of the two ends in a jump to the other, and each is also called, so that a stripped
// binary still shows them as two functions. There is then no loop here to interrupt: the
// signal is taken where a function is entered.
__attribute__((noinline)) static unsigned long ping(unsigned long n);

__attribute__((noinline)) static unsigned long pong(unsigned long n) { return stop ? n : ping(n + 1); }

__attribute__((noinline)) static unsigned long ping(unsigned long n) { return pong(n + 2); }

static void test_tail_calls(void) {
    unsigned long n;
    pid_t child;
    install(SIGUSR1, stopper, 0);
    stop = 1;
    sayn("tail calls return", ping(0));
    stop = 0;
    child = send_later(SIGUSR1, 50);
    n = pong(0);
    reap(child);
    sayn("tail calls interrupted", n > 0 && n % 3 == 0);
}

// --- fork in a handler ---

static void forker(int sig) {
    int status = 0;
    pid_t pid = fork();
    (void)sig;
    if (pid == 0) _exit(9);
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    sayn("fork in a handler: child exited with", pid > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void test_fork(void) {
    install(SIGUSR1, forker, 0);
    raise(SIGUSR1);
}

// --- a handler that has the interrupted code call a function ---

// spin_until(flag, out): gives `x1`..`x15`, `x19`..`x28` and `v0`..`v31` known values, loops
// until `*flag` is set, and stores them: `x<n>` to out[n], `v<n>` at byte 256 + 16 * n. The
// loop itself uses `x0` and `x16`, and nothing it keeps is in `x17`.
void spin_until(volatile int *flag, unsigned long *out);
// Where the handler sends the loop, as Go's `asyncPreempt` (`runtime/preempt_arm64.s`): it
// arrives with the address to resume at in `x30` and the interrupted `x30` on the stack,
// stores every register, calls `preempted`, loads them all back and jumps to that address
// through `x17`, the one register it does not give back.
void async_preempt(void);
__asm__(".text\n"
        ".globl spin_until\n"
        ".type spin_until, %function\n"
        "spin_until:\n"
        "  stp x29, x30, [sp, #-176]!\n"
        "  stp x19, x20, [sp, #16]\n"
        "  stp x21, x22, [sp, #32]\n"
        "  stp x23, x24, [sp, #48]\n"
        "  stp x25, x26, [sp, #64]\n"
        "  stp x27, x28, [sp, #80]\n"
        "  str x1, [sp, #96]\n"
        "  stp d8, d9, [sp, #112]\n"
        "  stp d10, d11, [sp, #128]\n"
        "  stp d12, d13, [sp, #144]\n"
        "  stp d14, d15, [sp, #160]\n"
        "  mov x29, sp\n"
        "  mov x16, #0x0101010101010101\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "  mov x17, #(\\r + 65)\n"
        "  mul x17, x17, x16\n"
        "  dup v\\r\\().2d, x17\n"
        "  .endr\n"
        "  .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,19,20,21,22,23,24,25,26,27,28\n"
        "  mov x\\r, #\\r\n"
        "  mul x\\r, x\\r, x16\n"
        "  .endr\n"
        "1:\n"
        "  ldr w16, [x0]\n"
        "  cbz w16, 1b\n"
        "  ldr x17, [sp, #96]\n"
        "  .irp r,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,19,20,21,22,23,24,25,26,27,28\n"
        "  str x\\r, [x17, #(\\r * 8)]\n"
        "  .endr\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "  str q\\r, [x17, #(256 + \\r * 16)]\n"
        "  .endr\n"
        "  ldp d8, d9, [sp, #112]\n"
        "  ldp d10, d11, [sp, #128]\n"
        "  ldp d12, d13, [sp, #144]\n"
        "  ldp d14, d15, [sp, #160]\n"
        "  ldp x19, x20, [sp, #16]\n"
        "  ldp x21, x22, [sp, #32]\n"
        "  ldp x23, x24, [sp, #48]\n"
        "  ldp x25, x26, [sp, #64]\n"
        "  ldp x27, x28, [sp, #80]\n"
        "  ldp x29, x30, [sp], #176\n"
        "  ret\n"
        ".size spin_until, .-spin_until\n"
        ".globl async_preempt\n"
        ".type async_preempt, %function\n"
        "async_preempt:\n"
        "  sub sp, sp, #784\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30\n"
        "  str x\\r, [sp, #(\\r * 8)]\n"
        "  .endr\n"
        "  mrs x0, nzcv\n"
        "  str x0, [sp, #248]\n"
        "  mrs x0, fpsr\n"
        "  str x0, [sp, #256]\n"
        "  mrs x0, fpcr\n"
        "  str x0, [sp, #264]\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "  str q\\r, [sp, #(272 + \\r * 16)]\n"
        "  .endr\n"
        "  bl preempted\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "  ldr q\\r, [sp, #(272 + \\r * 16)]\n"
        "  .endr\n"
        "  ldr x0, [sp, #264]\n"
        "  msr fpcr, x0\n"
        "  ldr x0, [sp, #256]\n"
        "  msr fpsr, x0\n"
        "  ldr x0, [sp, #248]\n"
        "  msr nzcv, x0\n"
        "  .irp r,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,18,19,20,21,22,23,24,25,26,27,28,29\n"
        "  ldr x\\r, [sp, #(\\r * 8)]\n"
        "  .endr\n"
        "  ldr x17, [sp, #240]\n"
        "  ldr x30, [sp, #784]\n"
        "  add sp, sp, #800\n"
        "  br x17\n"
        ".size async_preempt, .-async_preempt\n");

static volatile int preempt_flag;
static volatile sig_atomic_t preempt_signals;

// Called by `async_preempt`, on the interrupted code's stack and not in a handler. It works
// in the registers the loop keeps its values in, and lets the loop end.
void preempted(void) {
    volatile double d = 1.5;
    volatile long n = 77;
    for (int i = 0; i < 100; i++) {
        d = d * 1.25 + (double)n;
        n = n * 3 + i;
    }
    preempt_flag = 1;
}

// Go's `pushCall`: the interrupted code is made to have called `async_preempt` from where it
// was, with the link register it had pushed on its stack. The handler runs on the alternate
// stack, as Go's do, so what it writes below the interrupted stack pointer is not its own
// frame.
static void preempt(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    (void)sig;
    (void)si;
    preempt_signals++;
    uc->uc_mcontext.sp -= 16;
    *(unsigned long *)uc->uc_mcontext.sp = uc->uc_mcontext.regs[30];
    uc->uc_mcontext.regs[30] = uc->uc_mcontext.pc;
    uc->uc_mcontext.pc = (unsigned long)async_preempt;
}

static void test_preempt(void) {
    static unsigned long out[32 + 64];
    struct sigaction sa;
    stack_t ss;
    pid_t child;
    int ok = 1;
    ss.ss_sp = alt;
    ss.ss_size = sizeof alt;
    ss.ss_flags = 0;
    sigaltstack(&ss, 0);
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = preempt;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGUSR1, &sa, 0);
    child = send_later(SIGUSR1, 50);
    spin_until(&preempt_flag, out);
    reap(child);
    for (unsigned long r = 1; r <= 28; r++) {
        if (r < 16 || r > 18) ok = ok && out[r] == r * 0x0101010101010101UL;
    }
    for (unsigned long r = 0; r < 32; r++) {
        ok = ok && out[32 + 2 * r] == (r + 65) * 0x0101010101010101UL && out[33 + 2 * r] == out[32 + 2 * r];
    }
    sayn("the loop was sent through a function and came back", preempt_signals == 1 && preempt_flag == 1);
    sayn("with every register as it was", ok);
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, 0);
}

// --- a handler that edits the saved registers ---

static pid_t last_child;

static void landing(long a, double d) {
    reap(last_child);
    sayn("landed with x0", a);
    sayn("landed with d0 times two", (long)(d * 2.0));
    sayn("USR1 blocked", blocked(SIGUSR1));
    say("done\n");
    _exit(0);
}

// What the Go runtime does to preempt a goroutine: the interrupted code does not continue
// where it stopped but where the handler says.
static void redirect(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    double d = 2.5;
    (void)sig;
    (void)si;
    uc->uc_mcontext.pc = (unsigned long)landing;
    uc->uc_mcontext.regs[0] = 1234;
    // `d0` is the low half of `v0`.
    memcpy(&fpsimd_of(uc)->vregs[0], &d, sizeof d);
}

static void test_redirect(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = redirect;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, 0);
    last_child = send_later(SIGUSR1, 50);
    for (;;) spins++;
}

int main(void) {
    test_arguments();
    test_fpsimd();
    test_bare_sigreturn();
    test_masks();
    test_returned_mask();
    test_nested();
    test_altstack();
    test_siglongjmp();
    test_sleep();
    test_read("SA_RESTART, inline", SA_RESTART, 1);
    test_read("SA_RESTART, libc", SA_RESTART, 0);
    test_read("no SA_RESTART, inline", 0, 1);
    test_read("no SA_RESTART, libc", 0, 0);
    test_loop();
    test_tail_calls();
    test_fork();
    test_preempt();
    test_redirect();
    return 1;
}
