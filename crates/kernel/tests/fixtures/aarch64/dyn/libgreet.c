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
