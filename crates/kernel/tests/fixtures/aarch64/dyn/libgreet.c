// A shared library a program is linked against (`dynamic.c`), and that a plugin it opens
// with `dlopen` is linked against as well (`plugin.c`).
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

// Defined by the program: a library's reference to it is bound by the dynamic linker.
extern const char *program_name(void);

int greet_shared = 7;
static __thread int calls;
static volatile sig_atomic_t signals;

__attribute__((constructor)) static void loaded(void) { puts("libgreet: loaded"); }
__attribute__((destructor)) static void unloaded(void) { puts("libgreet: unloaded"); }

int greet_add(int a, int b) { calls++; return a + b; }
double greet_scale(double value, float by) { calls++; return value * by + 0.5; }
int greet_calls(void) { return calls; }

// Calls back into whoever called, `count` times, through a pointer.
long greet_each(long (*visit)(long, void *), long count, void *arg) {
    long sum = 0;
    for (long i = 0; i < count; i++) sum += visit(i, arg);
    return sum;
}

int greet_describe(char *out, size_t cap) {
    return snprintf(out, cap, "%s with %d shared", program_name(), greet_shared);
}

// A frame of the library between a `setjmp` and its `longjmp`, both in the program.
void greet_jump(jmp_buf env, int value) {
    char pad[64];
    memset(pad, value, sizeof pad);
    longjmp(env, value + pad[3]);
}

static void on_signal(int sig) { signals += sig; }
int greet_handle(int sig) {
    struct sigaction action = {.sa_handler = on_signal};
    return sigaction(sig, &action, 0);
}
int greet_signals(void) { return signals; }

// Faults twice inside the shared library: a load to retry (fixing x9) and a store to skip.
long greet_fault_resume(void);
__asm__(".text\n"
        ".globl greet_fault_resume\n"
        ".type greet_fault_resume, %function\n"
        "greet_fault_resume:\n"
        "  mov x9, #0\n"
        "  ldr x10, [x9, #16]\n"
        "  mov x9, #0\n"
        "  str x10, [x9, #32]\n"
        "  add x0, x10, #1\n"
        "  ret\n"
        ".size greet_fault_resume, .-greet_fault_resume\n");

// Crashes inside the shared library for crash-report tests (SUB-2771): a wild store in a
// leaf function, a framed caller into it, and a `brk` instruction.
__attribute__((noinline)) long greet_crash_store(volatile long *where, long value) {
    *where = value;
    return value + 1;
}

__attribute__((noinline)) long greet_crash_fault(long depth) {
    volatile long *wild = (volatile long *)0x30000000;
    return depth == 0 ? greet_crash_store(wild, 42) + 1 : greet_crash_fault(depth - 1) + 1;
}

__attribute__((noinline)) long greet_crash_brk(long x) {
    __asm__ volatile("brk #0x42" : "+r"(x) : : "memory");
    return x + 1;
}
