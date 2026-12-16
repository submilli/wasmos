// A program that generates AArch64 code at run time and runs it: what `docs/arch.md` section
// 8.16 says of generated code in a translated process, exercised. Dynamically linked, as the
// programs that do this are (a JavaScript engine, a regular-expression compiler).
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

enum { RET = 0xd65f03c0 };

static uint32_t *code;
static const size_t CODE_BYTES = 1 << 16;

// Writes `words` at `at` and tells the processor, as a code generator does.
static void *emit(uint32_t *at, const uint32_t *words, size_t count) {
    memcpy(at, words, count * 4);
    __builtin___clear_cache((char *)at, (char *)(at + count));
    return at;
}
#define EMIT(at, ...) emit((at), (const uint32_t[]){__VA_ARGS__}, sizeof((const uint32_t[]){__VA_ARGS__}) / 4)

static long twice(long x) { return 2 * x; }

static volatile long faults;
static volatile unsigned long fault_pc, fault_addr, fault_x0;
static long landing = 77;

// A load through a null pointer in generated code: the handler sees the registers of that
// instruction, and points the register at something that can be read.
static void on_fault(int sig, siginfo_t *info, void *context) {
    ucontext_t *uc = context;
    (void)sig;
    faults++;
    fault_pc = uc->uc_mcontext.pc;
    fault_addr = (unsigned long)info->si_addr;
    fault_x0 = uc->uc_mcontext.regs[0];
    uc->uc_mcontext.regs[1] = (unsigned long)&landing;
}

static sigjmp_buf gone;
static void on_gone(int sig, siginfo_t *info, void *context) {
    (void)sig, (void)context;
    fault_addr = (unsigned long)info->si_addr;
    siglongjmp(gone, 1);
}

static volatile long ticked;
static void on_tick(int sig) { (void)sig, ticked = 1; }

// How many regions of generated code the host has translated for this process, which is what
// it does with code that runs for long (`/proc/<pid>/dyncall`, `docs/abi.md` section 12.7).
static long regions(void) {
    char text[512];
    long count = -1;
    FILE *file = fopen("/proc/self/dyncall", "r");
    if (!file) return -1;
    while (fgets(text, sizeof text, file)) {
        if (sscanf(text, "regions %ld", &count) == 1) break;
    }
    fclose(file);
    return count;
}

// The end of the code that the address `inside` is in, from the program headers of the file
// it belongs to.
static uintptr_t code_end;
static int find_code(struct dl_phdr_info *info, size_t size, void *inside) {
    (void)size;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start = info->dlpi_addr + ph->p_vaddr, end = start + ph->p_memsz;
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) && (uintptr_t)inside >= start && (uintptr_t)inside < end) {
            code_end = end;
            return 1;
        }
    }
    return 0;
}

// A page of generated code right after the code of the file that `inside` is in: in the same
// 64 KiB as that code, where only `MAP_FIXED` puts it. Null if the 64 KiB has no room.
static uint32_t *after_code_of(void *inside) {
    code_end = 0;
    dl_iterate_phdr(find_code, inside);
    uintptr_t page = (code_end + 4095) & ~(uintptr_t)4095;
    if (code_end == 0 || page + 4096 > ((code_end + 0xffff) & ~(uintptr_t)0xffff)) return NULL;
    void *at = mmap((void *)page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    return at == MAP_FAILED ? NULL : at;
}

// What `libgreet.so` calls back.
const char *program_name(void) { return "jit"; }

// Generated code after a library's code, where `inside` is: called, calling a function of the
// library itself, which returns into the same 64 KiB, one of the C library and one of the
// program, and in a `fork` child.
static void after_code(const char *what, void *inside) {
    uint32_t *tail = inside ? after_code_of(inside) : NULL;
    if (!tail) {
        printf("%s: no room\n", what);
        return;
    }
    long (*add)(long, long) = EMIT(tail, 0x8b010000 /* add x0, x0, x1 */, RET);
    long (*apply)(long, long (*)(long)) =
        EMIT(tail + 16, 0xa9bf7bfd /* stp x29, x30, [sp, #-16]! */, 0xd63f0020 /* blr x1 */,
             0x91000400 /* add x0, x0, #1 */, 0xa8c17bfd /* ldp x29, x30, [sp], #16 */, RET);
    // The same, with two arguments and the function in x2.
    long (*apply2)(long, long, void *) =
        EMIT(tail + 32, 0xa9bf7bfd /* stp x29, x30, [sp, #-16]! */, 0xd63f0040 /* blr x2 */,
             0x91000400 /* add x0, x0, #1 */, 0xa8c17bfd /* ldp x29, x30, [sp], #16 */, RET);
    printf("%s: add %ld, apply the library %ld, labs %ld, twice %ld", what, add(40, 2), apply2(40, 1, inside),
           apply(-41, labs), apply(20, twice));
    pid_t child = fork();
    if (child == 0) _exit((int)add(30, 12));
    int status = 0;
    waitpid(child, &status, 0);
    printf(", child %d\n", WEXITSTATUS(status));
}

// `clone` for a thread, made by generated code: flags, stack, parent's and child's thread
// ids, and where the child writes its stack pointer. The child runs nothing but generated
// code, and ends with its own `exit`.
enum {
    THREAD_FLAGS = 0x100 /* CLONE_VM */ | 0x200 /* CLONE_FS */ | 0x400 /* CLONE_FILES */ | 0x800 /* CLONE_SIGHAND */ |
                   0x10000 /* CLONE_THREAD */ | 0x40000 /* CLONE_SYSVSEM */ | 0x200000 /* CLONE_CHILD_CLEARTID */,
    FUTEX_WAIT = 0,
};
static volatile int clone_tid = 1;
static volatile unsigned long clone_sp;

static void *in_thread(void *arg) {
    long (*sum)(long) = (long (*)(long))arg;
    return (void *)sum(1000);
}

int main(void) {
    code = mmap(NULL, CODE_BYTES, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) { perror("mmap"); return 1; }

    // add x0, x0, x1
    long (*add)(long, long) = EMIT(code, 0x8b010000, RET);
    printf("add: %ld\n", add(40, 2));

    // Calls the function in x1 and adds one to what it returns.
    long (*apply)(long, long (*)(long)) =
        EMIT(code + 16, 0xa9bf7bfd /* stp x29, x30, [sp, #-16]! */, 0xd63f0020 /* blr x1 */,
             0x91000400 /* add x0, x0, #1 */, 0xa8c17bfd /* ldp x29, x30, [sp], #16 */, RET);
    printf("apply: %ld\n", apply(20, twice));
    // And a generated function called by a generated function.
    long (*inc)(long) = EMIT(code + 24, 0x91000400 /* add x0, x0, #1 */, RET);
    printf("apply to generated: %ld\n", apply(5, inc));

    // The sum of 1..n, in a loop that runs long enough to be translated.
    uint32_t *loop = code + 32;
    long (*sum)(long) = EMIT(loop, 0xd2800001 /* mov x1, #0 */, 0x8b000021 /* add x1, x1, x0 */,
                             0xf1000400 /* subs x0, x0, #1 */, 0x54ffffc1 /* b.ne -8 */,
                             0xaa0103e0 /* mov x0, x1 */, RET);
    printf("sum: %ld\n", sum(3000000));
    long first = regions();
    // The same loop with one instruction changed in place: it counts instead.
    EMIT(loop + 1, 0x91000421 /* add x1, x1, #1 */);
    printf("count: %ld\n", sum(3000000));
    printf("translated: %s, and again once changed: %s\n", first > 0 ? "yes" : "no", regions() > first ? "yes" : "no");

    // Floating point and SIMD registers are the thread's own.
    double (*fadd)(double, double) = EMIT(code + 48, 0x1e612800 /* fadd d0, d0, d1 */, RET);
    printf("fadd: %.2f\n", fadd(1.25, 2.5));

    // A system call of the generated code's own.
    long (*pid)(void) = EMIT(code + 56, 0xd2801588 /* mov x8, #172 */, 0xd4000001 /* svc #0 */, RET);
    printf("getpid: %s\n", pid() == getpid() ? "same" : "different");

    // A fault, with a handler that repairs it.
    struct sigaction sa = {.sa_sigaction = on_fault, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &sa, NULL);
    uint32_t *loads = code + 64;
    long (*load)(long, long *) = EMIT(loads, 0xf9400020 /* ldr x0, [x1] */, RET);
    long loaded = load(123, NULL);
    printf("load: %ld after %ld fault, pc %s, address %lu, x0 %lu\n", loaded, (long)faults,
           fault_pc == (unsigned long)loads ? "exact" : "wrong", fault_addr, fault_x0);

    // A signal while generated code runs: the loop ends when the handler has run.
    signal(SIGALRM, on_tick);
    long (*wait_for)(volatile long *) =
        EMIT(code + 72, 0xf9400001 /* ldr x1, [x0] */, 0xb4ffffe1 /* cbz x1, -4 */, 0xaa0103e0 /* mov x0, x1 */, RET);
    struct itimerval once = {.it_value = {.tv_usec = 20000}};
    setitimer(ITIMER_REAL, &once, NULL);
    printf("tick: %ld\n", wait_for(&ticked));

    // Another thread runs the generated code with registers of its own.
    pthread_t thread;
    void *result;
    pthread_create(&thread, NULL, in_thread, sum);
    pthread_join(thread, &result);
    printf("thread: %ld\n", (long)result);

    // A child has the code its parent generated.
    pid_t child = fork();
    if (child == 0) _exit((int)add(30, 12));
    int status = 0;
    waitpid(child, &status, 0);
    printf("child: %d\n", WEXITSTATUS(status));

    // The system calls that make a process or a thread or leave a handler, made by generated
    // code itself and not by the C library. A `fork`: the child goes on after the `svc` in the
    // generated code, with the registers it had.
    long (*gen_fork)(long) =
        EMIT(code + 96, 0xaa0003e9 /* mov x9, x0 */, 0xd2800220 /* mov x0, #17 (SIGCHLD) */, 0xd2800001 /* mov x1, #0 */,
             0xd2800002 /* mov x2, #0 */, 0xd2800003 /* mov x3, #0 */, 0xd2800004 /* mov x4, #0 */,
             0xd2801b88 /* mov x8, #220 (clone) */, 0xd4000001 /* svc #0 */, 0xb5000040 /* cbnz x0, +8 */,
             0xcb0903e0 /* neg x0, x9 */, RET);
    long forked = gen_fork(42);
    if (forked == -42) _exit((int)add(30, 12));
    status = 0;
    if (forked > 0) waitpid((pid_t)forked, &status, 0);
    printf("generated fork: %s, child %d\n", forked > 0 ? "parent" : "failed", WEXITSTATUS(status));

    // A thread, on the stack it was given.
    long (*gen_thread)(long, void *, void *, void *, volatile int *, volatile unsigned long *) =
        EMIT(code + 112, 0xd2801b88 /* mov x8, #220 (clone) */, 0xd4000001 /* svc #0 */, 0xb50000c0 /* cbnz x0, +24 */,
             0x910003e9 /* mov x9, sp */, 0xf90000a9 /* str x9, [x5] */, 0xd2800000 /* mov x0, #0 */,
             0xd2800ba8 /* mov x8, #93 (exit) */, 0xd4000001 /* svc #0 */, RET);
    char *stack = malloc(1 << 16);
    void *top = (void *)(((uintptr_t)stack + (1 << 16)) & ~(uintptr_t)15);
    long tid = gen_thread(THREAD_FLAGS, top, NULL, NULL, &clone_tid, &clone_sp);
    for (int seen; tid > 0 && (seen = __atomic_load_n(&clone_tid, __ATOMIC_ACQUIRE)) != 0;) {
        syscall(SYS_futex, &clone_tid, FUTEX_WAIT, seen, NULL);
    }
    printf("generated thread: %s, on its stack %s\n", tid > 0 ? "ran" : "failed",
           clone_sp == (unsigned long)top ? "yes" : "no");
    free(stack);

    // A handler that is generated code and leaves with its own `rt_sigreturn`: it skips the load
    // that faulted and adds 99 to its `x0`. Twice, so the mask the handler ran with is gone.
    void *gen_handler =
        EMIT(code + 128, 0xf940dc49 /* ldr x9, [x2, #440] (pc) */, 0x91001129 /* add x9, x9, #4 */,
             0xf900dc49 /* str x9, [x2, #440] */, 0xf9405c49 /* ldr x9, [x2, #184] (x0) */,
             0x91018d29 /* add x9, x9, #99 */, 0xf9005c49 /* str x9, [x2, #184] */,
             0xd2801168 /* mov x8, #139 (rt_sigreturn) */, 0xd4000001 /* svc #0 */);
    sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))gen_handler;
    sigaction(SIGSEGV, &sa, NULL);
    long skipped = load(1, NULL);
    printf("generated sigreturn: %ld %ld\n", skipped, load(2, NULL));

    // Pages that may not be executed any more: a jump there is a fault at that address.
    sa.sa_sigaction = on_gone;
    sigaction(SIGSEGV, &sa, NULL);
    mprotect(code, CODE_BYTES, PROT_READ | PROT_WRITE);
    if (sigsetjmp(gone, 1) == 0) {
        printf("not executable: %ld\n", add(1, 1));
    } else {
        printf("not executable: fault %s\n", fault_addr == (unsigned long)code ? "at the code" : "elsewhere");
    }
    mprotect(code, CODE_BYTES, PROT_READ | PROT_EXEC);
    printf("executable again: %ld\n", add(1, 1));
    munmap(code, CODE_BYTES);
    if (sigsetjmp(gone, 1) == 0) {
        printf("unmapped: %ld\n", add(1, 1));
    } else {
        printf("unmapped: fault %s\n", fault_addr == (unsigned long)code ? "at the code" : "elsewhere");
    }

    // Code in the 64 KiB of a module's code, after it. Not the C library's: data follows its
    // code. Nor the program's: its code is below `DYN_BASE`, where nothing can be mapped
    // executable.
    void *greet = dlopen("libgreet.so", RTLD_NOW);
    after_code("after a library's code", greet ? dlsym(greet, "greet_add") : NULL);
    return 0;
}
