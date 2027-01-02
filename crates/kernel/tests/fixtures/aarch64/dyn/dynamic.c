// A dynamically linked program: what `docs/abi.md` section 16.10 says of one, exercised.
// Linked against `libgreet.so` (`libgreet.c`) and musl's `libc.so`; opens `plugin.so`
// (`plugin.c`) itself. The dynamic linker is the stock one of a distribution.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

extern int greet_shared;
int greet_add(int, int);
double greet_scale(double, float);
int greet_calls(void);
long greet_each(long (*)(long, void *), long, void *);
int greet_describe(char *, size_t);
void greet_jump(jmp_buf, int);
int greet_handle(int);
int greet_signals(void);
long greet_fault_resume(void);
long greet_crash_store(volatile long *, long);
long greet_crash_fault(long);
long greet_crash_brk(long);

static const char *name = "dynamic";
const char *program_name(void) { return name; }

__attribute__((constructor)) static void started(void) { puts("program: constructors"); }
__attribute__((destructor)) static void finished(void) { puts("program: destructors"); }

static long square_plus(long i, void *arg) { return i * i + *(long *)arg; }
static int descending(const void *a, const void *b) { return *(const int *)b - *(const int *)a; }

static int count_object(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    // The program, libgreet, libc (which is the dynamic linker) and, once open, the plugin.
    if (info->dlpi_phnum > 0) ++*(int *)data;
    return 0;
}

static long (*compute)(long);

static void *worker(void *arg) {
    long id = (long)arg;
    // Each thread has the library's thread-local counter to itself.
    for (long i = 0; i < 1000 + id; i++) greet_add((int)i, 1);
    if (id == 2) {
        // The first `dlopen` of the process, by a thread other than the first, while the
        // others run.
        void *plugin = dlopen("plugin.so", RTLD_NOW);
        if (!plugin) { printf("dlopen: %s\n", dlerror()); exit(1); }
        compute = (long (*)(long))dlsym(plugin, "plugin_compute");
    }
    return (void *)(long)greet_calls();
}

static long dyn_retry_buf[4];
static volatile int dyn_faults;
static void on_dyn_segv(int sig, siginfo_t *info, void *ctx) {
    ucontext_t *uc = ctx;
    int n = dyn_faults++;
    (void)sig;
    if (n == 0 && (unsigned long)info->si_addr == 16) {
        // Retry the faulting load inside libgreet.so with a valid base register.
        uc->uc_mcontext.regs[9] = (unsigned long)dyn_retry_buf;
    } else if (n == 1 && (unsigned long)info->si_addr == 32) {
        // Skip the faulting store inside libgreet.so.
        uc->uc_mcontext.pc += 4;
    } else {
        _exit(3);
    }
}

static int child(void) {
    char text[64];
    greet_describe(text, sizeof text);
    printf("exec: %s, %d + %d = %d\n", text, 20, 22, greet_add(20, 22));
    return 9;
}

static int fault_resume(void) {
    dyn_retry_buf[2] = 0x200;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_dyn_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, 0);
    long got = greet_fault_resume();
    printf("libgreet fault resume: faults %d, returned %#lx\n", dyn_faults, got);
    return 0;
}

__attribute__((noinline)) long crash_caller_fault(void) {
    puts("about to crash in libgreet");
    fflush(stdout);
    return greet_crash_fault(1) + 1;
}

__attribute__((noinline)) long crash_caller_leaf(void) {
    puts("about to leaf crash in libgreet");
    fflush(stdout);
    return greet_crash_store((volatile long *)0x30000000, 42) + 1;
}

__attribute__((noinline)) long crash_caller_brk(void) {
    puts("about to brk in libgreet");
    fflush(stdout);
    return greet_crash_brk(7) + 1;
}

__attribute__((noinline)) long crash_caller_plugin(int use_brk) {
    void *plugin = dlopen("plugin.so", RTLD_NOW);
    if (!plugin) _exit(2);
    long (*fn)(long) = (long (*)(long))dlsym(plugin, use_brk ? "plugin_crash_brk" : "plugin_crash_fault");
    if (!fn) _exit(3);
    puts(use_brk ? "about to brk via plugin" : "about to crash via plugin");
    fflush(stdout);
    return fn(0) + 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    if (argc > 1 && !strcmp(argv[1], "fault")) return fault_resume();
    if (argc > 1 && !strcmp(argv[1], "crash-fault")) return (int)crash_caller_fault();
    if (argc > 1 && !strcmp(argv[1], "crash-leaf")) return (int)crash_caller_leaf();
    if (argc > 1 && !strcmp(argv[1], "crash-brk")) return (int)crash_caller_brk();
    if (argc > 1 && !strcmp(argv[1], "crash-plugin-fault")) return (int)crash_caller_plugin(0);
    if (argc > 1 && !strcmp(argv[1], "crash-plugin-brk")) return (int)crash_caller_plugin(1);

    // Calls into the library and back, integer and floating-point arguments.
    long bias = 5;
    printf("add %d, scale %.2f, each %ld\n", greet_add(40, 2), greet_scale(2.5, 3.0f),
           greet_each(square_plus, 4, &bias));
    // Data of the library, read and written from here.
    greet_shared += 3;
    char text[64];
    greet_describe(text, sizeof text);
    printf("describe: %s\n", text);
    // libc calls back into the program.
    int values[] = {3, 9, 1, 7, 5};
    qsort(values, 5, sizeof *values, descending);
    printf("sorted %d %d %d %d %d\n", values[0], values[1], values[2], values[3], values[4]);

    jmp_buf env;
    int jumped = setjmp(env);
    if (!jumped) greet_jump(env, 4);
    printf("longjmp through the library: %d\n", jumped);

    greet_handle(SIGUSR1);
    raise(SIGUSR1);
    raise(SIGUSR1);
    printf("signals handled in the library: %d\n", greet_signals() / SIGUSR1);

    int objects = 0;
    dl_iterate_phdr(count_object, &objects);
    printf("objects before dlopen: %d\n", objects);

    pthread_t threads[4];
    for (long i = 0; i < 4; i++) pthread_create(&threads[i], 0, worker, (void *)i);
    void *calls[4];
    for (long i = 0; i < 4; i++) pthread_join(threads[i], &calls[i]);
    for (long i = 0; i < 4; i++) printf("thread %ld: %ld calls\n", i, (long)calls[i]);
    printf("first thread: %d calls\n", greet_calls());

    objects = 0;
    dl_iterate_phdr(count_object, &objects);
    printf("objects after dlopen: %d, compute(1) = %ld\n", objects, compute(1));
    void *again = dlopen("plugin.so", RTLD_NOW | RTLD_NOLOAD);
    int *version = dlsym(again, "plugin_version");
    const char *(*plugin_name)(void) = (const char *(*)(void))dlsym(again, "plugin_name");
    printf("%s version %d, missing symbol %p\n", plugin_name(), *version, dlsym(again, "plugin_missing"));
    printf("missing library: %s\n", dlopen("libnone.so", RTLD_NOW) ? "opened" : "refused");
    Dl_info info;
    printf("dladdr: %s\n", dladdr((void *)compute, &info) ? strrchr(info.dli_fname, '/') + 1 : "none");

    // A forked child has every object the parent had, the one opened later included.
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        *version = 5;
        printf("child: compute(2) = %ld, add %d\n", compute(2), greet_add(1, 2));
        fflush(stdout);
        _exit(3);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    printf("child exited %d, version here %d\n", WEXITSTATUS(status), *version);

    // And a new image, linked from the start again.
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        execl(argv[0], argv[0], "child", (char *)0);
        _exit(127);
    }
    waitpid(pid, &status, 0);
    printf("exec exited %d\n", WEXITSTATUS(status));
    return 0;
}
