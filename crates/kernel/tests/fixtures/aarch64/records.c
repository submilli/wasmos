// Chains of calls, made and left many times over.
//
// When a program's code runs as the processor's own instructions (docs/arch.md section
// 8.17), a function with a frame keeps a record of 16 bytes on the host's stack while it
// runs, and takes it off when it returns. Nothing checks that when the code is built. Here
// 25.6 million calls are made and returned from, directly and through a pointer: a record
// that stayed behind at any of them would use up the host's stack long before the end.
// Chains are also left by `longjmp` and by a signal handler's `siglongjmp`, a thousand times
// each. What those leave on the host's stack stays there until the stack is nearly used up,
// and then goes all at once: a host whose threads have a small stack fills it many times
// over here (SUB-2736).
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#define DEPTH 64
#define ROUNDS 400000
#define LEFT 1000

static jmp_buf env;
static sigjmp_buf out;
static volatile long sink;

__attribute__((noinline)) static long down(int depth, int leave) {
    volatile char pad[48];
    pad[0] = (char)depth;
    if (depth == 0) {
        if (leave) longjmp(env, 1);
        return pad[0];
    }
    long below = down(depth - 1, leave);
    // Not a tail call: the frame is still there when the call comes back.
    return below + pad[0] + 1;
}

// A call through a pointer and a return from it, at every depth.
typedef long (*step_fn)(int, void *);
__attribute__((noinline)) static long hop(int depth, void *next) {
    if (depth == 0) return 1;
    return ((step_fn)next)(depth - 1, next) + 1;
}

static void jump_out(int sig) { siglongjmp(out, sig); }

// A signal at the bottom of a chain of calls, whose handler jumps out of all of it.
__attribute__((noinline)) static long down_to_a_signal(int depth) {
    volatile char pad[48];
    pad[0] = (char)depth;
    if (depth == 0) {
        raise(SIGUSR1);
        return pad[0];
    }
    return down_to_a_signal(depth - 1) + pad[0] + 1;
}

int main(void) {
    long total = 0;
    for (int round = 0; round < ROUNDS; round++) total += down(DEPTH, 0);
    printf("returned: %ld\n", total);

    total = 0;
    for (int round = 0; round < ROUNDS; round++) total += hop(DEPTH, hop);
    printf("through a pointer: %ld\n", total);

    total = 0;
    for (int round = 0; round < LEFT; round++) {
        if (setjmp(env) == 0) {
            sink = down(DEPTH, 1);
        } else {
            total++;
        }
    }
    printf("left by longjmp: %ld\n", total);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = jump_out;
    sigaction(SIGUSR1, &sa, 0);
    total = 0;
    for (int round = 0; round < LEFT; round++) {
        if (sigsetjmp(out, 1) == 0) {
            sink = down_to_a_signal(DEPTH);
        } else {
            total++;
        }
    }
    printf("left by a handler: %ld\n", total);

    // And the calls still return after all that was left.
    printf("returned again: %ld\n", down(DEPTH, 0) + hop(DEPTH, hop));
    return 0;
}
