// A `linux/aarch64` program that exercises `brk`, `__builtin_trap()`, `udf` and another
// undefined word, with and without signal handlers (`docs/abi.md` section 18.6):
// - Unhandled `brk #7` and `__builtin_trap()` end the child with `SIGTRAP`; unhandled `udf #0`
//   ends the child with `SIGILL`.
// - Blocking or ignoring `SIGTRAP` / `SIGILL` still ends the child with that signal.
// - A `SA_SIGINFO` handler for `SIGTRAP` or `SIGILL` receives `si_code` (`TRAP_BRKPT` or
//   `ILL_ILLOPC`), `si_addr` and `uc_mcontext.pc` at the trapping instruction, and the
//   registers as they were before it.
// - Leaving a handler via `siglongjmp`, redirecting `pc` to a function start, advancing
//   `pc` past the trapping instruction, and `SA_RESETHAND` returning to `pc` all match Linux.
//
// With argument `brk` or `udf`, executes that instruction in the main process for PID 1
// crash tests.
// See README.md for how the binary was built.
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static int blocked(int sig) {
    sigset_t cur;
    sigprocmask(SIG_BLOCK, 0, &cur);
    return sigismember(&cur, sig);
}

static int run_child_sig(void (*fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fn();
        _exit(0);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    return WIFSIGNALED(status) ? WTERMSIG(status) : -WEXITSTATUS(status);
}

// --- assembly trap sites with exported labels for exact PC checks ---

extern const char brk7_site[];
extern const char brk3_site[];
extern const char brk9_site[];
extern const char brk_reset_site[];
extern const char udf0_site[];
extern const char udf_redirect_site[];
extern const char udf_skip_site[];
extern const char undef_word_site[];

void do_brk7_regs(void);
void do_brk3_redirect(void);
long do_brk9_skip(void);
void do_brk_reset(void);
void do_udf0_regs(void);
void do_udf_redirect(void);
long do_udf_skip(void);
void do_undef_word(void);

__asm__(".text\n"
        ".globl do_brk7_regs, brk7_site\n"
        ".type do_brk7_regs, %function\n"
        "do_brk7_regs:\n"
        "  mov x19, #0x1234\n"
        "  mov x20, #0x5678\n"
        "brk7_site:\n"
        "  brk #7\n"
        "  ret\n"
        ".size do_brk7_regs, .-do_brk7_regs\n"
        "\n"
        ".globl do_brk3_redirect, brk3_site\n"
        ".type do_brk3_redirect, %function\n"
        "do_brk3_redirect:\n"
        "brk3_site:\n"
        "  brk #3\n"
        "  ret\n"
        ".size do_brk3_redirect, .-do_brk3_redirect\n"
        "\n"
        ".globl do_brk9_skip, brk9_site\n"
        ".type do_brk9_skip, %function\n"
        "do_brk9_skip:\n"
        "  mov x0, #11\n"
        "brk9_site:\n"
        "  brk #9\n"
        "  add x0, x0, #66\n"
        "  ret\n"
        ".size do_brk9_skip, .-do_brk9_skip\n"
        "\n"
        ".globl do_brk_reset, brk_reset_site\n"
        ".type do_brk_reset, %function\n"
        "do_brk_reset:\n"
        "  mov x0, #5\n"
        "brk_reset_site:\n"
        "  brk #5\n"
        "  ret\n"
        ".size do_brk_reset, .-do_brk_reset\n"
        "\n"
        ".globl do_udf0_regs, udf0_site\n"
        ".type do_udf0_regs, %function\n"
        "do_udf0_regs:\n"
        "  mov x19, #0x2345\n"
        "  mov x20, #0x6789\n"
        "udf0_site:\n"
        "  .inst 0x00000000\n"
        "  ret\n"
        ".size do_udf0_regs, .-do_udf0_regs\n"
        "\n"
        ".globl do_udf_redirect, udf_redirect_site\n"
        ".type do_udf_redirect, %function\n"
        "do_udf_redirect:\n"
        "udf_redirect_site:\n"
        "  .inst 0x00000000\n"
        "  ret\n"
        ".size do_udf_redirect, .-do_udf_redirect\n"
        "\n"
        ".globl do_udf_skip, udf_skip_site\n"
        ".type do_udf_skip, %function\n"
        "do_udf_skip:\n"
        "  mov x0, #22\n"
        "udf_skip_site:\n"
        "  .inst 0x00000000\n"
        "  add x0, x0, #66\n"
        "  ret\n"
        ".size do_udf_skip, .-do_udf_skip\n"
        "\n"
        ".globl do_undef_word, undef_word_site\n"
        ".type do_undef_word, %function\n"
        "do_undef_word:\n"
        "undef_word_site:\n"
        "  .inst 0x0000beef\n"
        "  ret\n"
        ".size do_undef_word, .-do_undef_word\n");

// --- unhandled children ---

static void child_brk(void) { __asm__ volatile("brk #7"); }
static void child_builtin_trap(void) { __builtin_trap(); }
static void child_udf(void) { __asm__ volatile(".inst 0x00000000"); }

static void block_sig(int sig) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    sigprocmask(SIG_BLOCK, &set, 0);
}

static void child_brk_blocked(void) {
    block_sig(SIGTRAP);
    __asm__ volatile("brk #1");
}

static void child_brk_ignored(void) {
    signal(SIGTRAP, SIG_IGN);
    __asm__ volatile("brk #1");
}

static void child_udf_blocked(void) {
    block_sig(SIGILL);
    __asm__ volatile(".inst 0x00000000");
}

static void child_udf_ignored(void) {
    signal(SIGILL, SIG_IGN);
    __asm__ volatile(".inst 0x00000000");
}

static void on_resethand(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    if (sig == SIGTRAP && si->si_code == TRAP_BRKPT && uc->uc_mcontext.pc == (uintptr_t)brk_reset_site) {
        const char msg[] = "resethand handler ran\n";
        (void)!write(1, msg, sizeof msg - 1);
    }
    // Return without changing pc: re-executing brk now takes SIG_DFL -> SIGTRAP.
}

static void child_brk_resethand(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_resethand;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigaction(SIGTRAP, &sa, 0);
    do_brk_reset();
}

// --- handlers that recover ---

static sigjmp_buf env;
static volatile int got_sig, got_signo, got_code;
static volatile uintptr_t got_addr, got_pc;
static volatile unsigned long got_x19, got_x20;

static void on_longjmp(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    got_sig = sig;
    got_signo = si->si_signo;
    got_code = si->si_code;
    got_addr = (uintptr_t)si->si_addr;
    got_pc = uc->uc_mcontext.pc;
    got_x19 = uc->uc_mcontext.regs[19];
    got_x20 = uc->uc_mcontext.regs[20];
    siglongjmp(env, sig);
}

static volatile long landed_arg;
static volatile int landed_sig_blocked;
static volatile int redirect_check_sig;

static void trap_landed(long arg) {
    landed_arg = arg;
    landed_sig_blocked = blocked(redirect_check_sig);
    siglongjmp(env, 100);
}

static volatile long redirect_arg_to_pass;

static void on_redirect(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    got_sig = sig;
    got_code = si->si_code;
    got_addr = (uintptr_t)si->si_addr;
    got_pc = uc->uc_mcontext.pc;
    uc->uc_mcontext.pc = (unsigned long)trap_landed;
    uc->uc_mcontext.regs[0] = (unsigned long)redirect_arg_to_pass;
}

static void on_skip(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = ctx;
    got_sig = sig;
    got_code = si->si_code;
    got_addr = (uintptr_t)si->si_addr;
    got_pc = uc->uc_mcontext.pc;
    uc->uc_mcontext.pc += 4;
}

static void install_siginfo(int sig, void (*handler)(int, siginfo_t *, void *)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa, 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "brk") == 0) {
        puts("about to brk");
        fflush(stdout);
        __asm__ volatile("brk #1");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "udf") == 0) {
        puts("about to udf");
        fflush(stdout);
        __asm__ volatile(".inst 0x00000000");
        return 0;
    }

    // 1. Unhandled traps in child processes.
    printf("unhandled brk: sig %d\n", run_child_sig(child_brk));
    printf("unhandled builtin_trap: sig %d\n", run_child_sig(child_builtin_trap));
    printf("unhandled udf: sig %d\n", run_child_sig(child_udf));
    printf("blocked brk: sig %d\n", run_child_sig(child_brk_blocked));
    printf("ignored brk: sig %d\n", run_child_sig(child_brk_ignored));
    printf("blocked udf: sig %d\n", run_child_sig(child_udf_blocked));
    printf("ignored udf: sig %d\n", run_child_sig(child_udf_ignored));
    printf("resethand brk: sig %d\n", run_child_sig(child_brk_resethand));

    // 2. Handlers leaving through siglongjmp.
    install_siginfo(SIGTRAP, on_longjmp);
    int r = sigsetjmp(env, 1);
    if (r == 0) {
        do_brk7_regs();
    }
    printf("brk longjmp: r %d, sig %d, signo %d, code %d, addr ok %d, pc ok %d, regs ok %d, blocked %d\n",
           r, got_sig, got_signo, got_code == TRAP_BRKPT, got_addr == (uintptr_t)brk7_site,
           got_pc == (uintptr_t)brk7_site, got_x19 == 0x1234 && got_x20 == 0x5678, blocked(SIGTRAP));

    install_siginfo(SIGILL, on_longjmp);
    r = sigsetjmp(env, 1);
    if (r == 0) {
        do_udf0_regs();
    }
    printf("udf longjmp: r %d, sig %d, signo %d, code %d, addr ok %d, pc ok %d, regs ok %d, blocked %d\n",
           r, got_sig, got_signo, got_code == ILL_ILLOPC, got_addr == (uintptr_t)udf0_site,
           got_pc == (uintptr_t)udf0_site, got_x19 == 0x2345 && got_x20 == 0x6789, blocked(SIGILL));

    r = sigsetjmp(env, 1);
    if (r == 0) {
        do_undef_word();
    }
    printf("undef word longjmp: r %d, sig %d, code %d, addr ok %d, pc ok %d\n",
           r, got_sig, got_code == ILL_ILLOPC, got_addr == (uintptr_t)undef_word_site,
           got_pc == (uintptr_t)undef_word_site);

    // 3. Handlers redirecting pc to a function start.
    install_siginfo(SIGTRAP, on_redirect);
    redirect_check_sig = SIGTRAP;
    redirect_arg_to_pass = 42;
    r = sigsetjmp(env, 1);
    if (r == 0) {
        do_brk3_redirect();
    }
    printf("brk redirect: r %d, sig %d, code %d, addr ok %d, pc ok %d, arg %ld, blocked %d\n",
           r, got_sig, got_code == TRAP_BRKPT, got_addr == (uintptr_t)brk3_site,
           got_pc == (uintptr_t)brk3_site, landed_arg, landed_sig_blocked);

    install_siginfo(SIGILL, on_redirect);
    redirect_check_sig = SIGILL;
    redirect_arg_to_pass = 99;
    r = sigsetjmp(env, 1);
    if (r == 0) {
        do_udf_redirect();
    }
    printf("udf redirect: r %d, sig %d, code %d, addr ok %d, pc ok %d, arg %ld, blocked %d\n",
           r, got_sig, got_code == ILL_ILLOPC, got_addr == (uintptr_t)udf_redirect_site,
           got_pc == (uintptr_t)udf_redirect_site, landed_arg, landed_sig_blocked);

    // 4. Handlers advancing pc past the trapping instruction.
    install_siginfo(SIGTRAP, on_skip);
    long v = do_brk9_skip();
    printf("brk skip: v %ld, sig %d, code %d, addr ok %d, pc ok %d\n",
           v, got_sig, got_code == TRAP_BRKPT, got_addr == (uintptr_t)brk9_site,
           got_pc == (uintptr_t)brk9_site);

    install_siginfo(SIGILL, on_skip);
    v = do_udf_skip();
    printf("udf skip: v %ld, sig %d, code %d, addr ok %d, pc ok %d\n",
           v, got_sig, got_code == ILL_ILLOPC, got_addr == (uintptr_t)udf_skip_site,
           got_pc == (uintptr_t)udf_skip_site);

    return 0;
}
