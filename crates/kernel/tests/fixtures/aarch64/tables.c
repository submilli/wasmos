// The function tables of a translated `linux/aarch64` executable: what a call or jump through
// a pointer reaches when several functions share a table slot, and when code lies far apart.
// Built twice: as it is, and with the `.far` section 64 MiB above the rest (`tables-far.ld`),
// where the module needs a second table.
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

// A slot stands for sixteen bytes of code, four instructions.
//
// `tiny0`..`tiny3` are one instruction each, a jump to the function that has the value, and
// fill one slot: the slot holds `tiny0`, and a call of another reaches it through `tiny0`.
// `value0`..`value3` are two instructions each and share two slots.
//
// `before` is 24 bytes, so its last eight share a slot with the start of `after`, and the
// slot holds `after`. `before_tail` is an address in those eight bytes that is no function:
// the program only has it in data.
__asm__(".text\n"
        ".balign 16\n"
        ".globl tiny0, tiny1, tiny2, tiny3, before, after\n"
        "tiny0: b value0\n"
        "tiny1: b value1\n"
        "tiny2: b value2\n"
        "tiny3: b value3\n"
        "value0: mov w0, #10\n ret\n"
        "value1: mov w0, #11\n ret\n"
        "value2: mov w0, #12\n ret\n"
        "value3: mov w0, #13\n ret\n"
        ".balign 16\n"
        "before: mov w0, #20\n ret\n nop\n nop\n"
        "before_tail: mov w0, #21\n ret\n"
        "after: mov w0, #22\n ret\n"
        ".data\n"
        ".balign 8\n"
        ".globl before_tail_ptr\n"
        "before_tail_ptr: .quad before_tail\n"
        ".text\n");

typedef int (*fn)(void);
extern int tiny0(void), tiny1(void), tiny2(void), tiny3(void), before(void), after(void);
extern fn volatile before_tail_ptr;

static fn volatile near[] = {tiny0, tiny1, tiny2, tiny3, before, after};

// A jump through a pointer, not a call.
__attribute__((noinline)) static int tail(fn f) { return f(); }

#define FAR __attribute__((section(".far"), noinline))
FAR int far_leaf(void) { return 40; }
FAR int far_call(fn f, int x) { return f() + x; }
FAR int far_tail(fn f) { return f(); }
FAR void far_jump(jmp_buf env, int value) { longjmp(env, value); }

static fn volatile far_leaf_ptr = far_leaf;
static int (*volatile far_call_ptr)(fn, int) = far_call;
static int (*volatile far_tail_ptr)(fn) = far_tail;
static void (*volatile far_jump_ptr)(jmp_buf, int) = far_jump;

static jmp_buf env;
static int jump_out(void) { longjmp(env, 7); }

static volatile sig_atomic_t handled;
static void handler(int sig) { handled = sig; }

// An address that is in no table.
static fn volatile wild = (fn)0x30000000;

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "wild")) {
        puts("about to jump");
        fflush(stdout);
        return wild();
    }

    // Called by name too, so each is a function to the translator whatever the file's
    // symbol table says.
    printf("direct %d %d %d %d %d %d\n", tiny0(), tiny1(), tiny2(), tiny3(), before(), after());

    printf("called");
    for (unsigned i = 0; i < sizeof near / sizeof *near; i++) printf(" %d", near[i]());
    printf(" %d\n", before_tail_ptr());

    printf("jumped");
    for (unsigned i = 0; i < sizeof near / sizeof *near; i++) printf(" %d", tail(near[i]));
    printf(" %d\n", tail(before_tail_ptr));

    // Into the far code and back out of it, by call and by jump.
    printf("far %d %d %d %d\n", far_leaf_ptr(), far_call_ptr(near[2], 100), far_tail_ptr(near[3]),
           far_call_ptr(before_tail_ptr, 200));
    printf("far to far %d %d\n", far_call_ptr(far_leaf_ptr, 300), far_tail_ptr(far_leaf_ptr));

    // A return to an address the caller did not expect, from near code and from far code.
    int value = setjmp(env);
    if (value == 0) far_call_ptr(jump_out, 0);
    if (value == 7) {
        printf("longjmp from near %d\n", value);
        far_jump_ptr(env, 8);
    }
    printf("longjmp from far %d\n", value);

    // A handler returns to an address that is no code: the last slot of the last table.
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
    printf("handler returned %d\n", handled == SIGUSR1);
    return 0;
}
