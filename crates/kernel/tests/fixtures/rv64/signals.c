// A `linux/riscv64` program whose signal handlers run (`docs/abi.md` section 16.6): the
// handler's three arguments and its `ucontext`, masks, nesting, `sigaltstack`, `siglongjmp`,
// a handler that interrupts a sleep, a blocked `read` (with and without `SA_RESTART`), a loop
// and a chain of tail calls that make no system call, `fork` in a handler, and a handler that
// edits the saved registers, the way the Go runtime preempts a goroutine.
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

static void describe(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    char here;
    uintptr_t sp = uc->uc_mcontext.__gregs[REG_SP];
    sayn("handler got signal", sig);
    sayn("siginfo names it", si->si_signo == sig);
    sayn("sent with tkill", si->si_code == SI_TKILL);
    sayn("sent by us", si->si_pid == getpid());
    sayn("saved sp is just above the handler", sp > (uintptr_t)&here && sp - (uintptr_t)&here < 8192);
    sayn("saved pc is set", uc->uc_mcontext.__gregs[REG_PC] != 0);
    sayn("not on an alternate stack", uc->uc_stack.ss_flags == SS_DISABLE);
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

static void test_altstack(void) {
    stack_t ss, cur;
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
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, 0);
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

// `read` with the number loaded right before the `ecall`: a system call the translator knows
// by name. musl's own `read` goes through its cancellation-point wrapper, which takes the
// number as an argument.
static long read_inline(int fd, void *buf, size_t n) {
    register long a0 __asm__("a0") = fd;
    register long a1 __asm__("a1") = (long)buf;
    register long a2 __asm__("a2") = (long)n;
    register long a7 __asm__("a7") = SYS_read;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    return a0;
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

// --- a handler that edits the saved registers ---

static pid_t last_child;

static void landing(long a, double d) {
    reap(last_child);
    sayn("landed with a0", a);
    sayn("landed with fa0 times two", (long)(d * 2.0));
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
    uc->uc_mcontext.__gregs[REG_PC] = (unsigned long)landing;
    uc->uc_mcontext.__gregs[REG_A0] = 1234;
    memcpy(&uc->uc_mcontext.__fpregs.__d.__f[10], &d, sizeof d);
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
    test_redirect();
    return 1;
}
