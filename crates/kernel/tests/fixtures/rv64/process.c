// A `linux/riscv64` program that creates processes every way stock musl does
// (`docs/abi.md` section 16): `fork` from the middle of a call chain, `clone` through the
// generic `syscall()` wrapper, `clone3`, the `vfork`-style `clone` behind `posix_spawn`,
// `system` and `popen`, and `execv`. It also runs a child off the end of its stack.
//
// The test installs it as /bin/process next to a WebAssembly busybox (/bin/sh, /bin/echo).
// See README.md for how the binary was built.
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int counter = 100;
static char *heap;

// `struct clone_args` of `linux/sched.h`, which musl does not declare.
struct clone3_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

// musl has no wrapper for `clone3`. With the number loaded right before the `ecall`, this is
// a system call the translator knows by name.
static inline __attribute__((always_inline)) long clone3(struct clone3_args *args) {
    register long a0 __asm__("a0") = (long)args;
    register long a1 __asm__("a1") = sizeof *args;
    register long a7 __asm__("a7") = SYS_clone3;
    __asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a7) : "memory");
    return a0;
}

static pid_t fork_checked(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(2);
    }
    return pid;
}

static void reap(pid_t pid, const char *who) {
    int status = 0;
    pid_t got = waitpid(pid, &status, 0);
    if (WIFSIGNALED(status)) {
        printf("%s: reaped=%d signal=%d\n", who, got == pid, WTERMSIG(status));
    } else {
        printf("%s: reaped=%d exited=%d code=%d\n", who, got == pid, WIFEXITED(status), WEXITSTATUS(status));
    }
}

// Forks at the bottom of a recursion. Every frame above holds a value the return path needs.
static long fork_at_depth(int depth, long salt, double scale, pid_t *child) {
    volatile long local = salt * 3 + depth;
    double mine = scale * 1.25 + depth;
    if (depth > 0) {
        long below = fork_at_depth(depth - 1, salt + 1, mine, child);
        return below + local + (long)(mine * 8);
    }
    *child = fork_checked();
    if (*child == 0) {
        counter += 1;
        strcpy(heap, "child");
    }
    return (long)(mine * 8);
}

__attribute__((noinline)) static void touch(volatile char *frame, size_t len) {
    frame[0] = 1;
    frame[len - 1] = 1;
}

// Each frame is smaller than a page, so the stack cannot step over the page below it.
__attribute__((noinline)) static long overflow(long depth) {
    char frame[16384];
    touch(frame, sizeof frame);
    return overflow(depth + 1) + frame[0];
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "echo") == 0) {
        printf("%s:", argv[1]);
        for (int i = 2; i < argc; i++) printf(" %s", argv[i]);
        printf("\n");
        return 3;
    }

    heap = malloc(64);
    strcpy(heap, "parent");
    pid_t self = getpid();

    pid_t child = -1;
    long sum = fork_at_depth(12, 7, 0.5, &child);
    if (child == 0) {
        printf("child: sum=%ld counter=%d heap=%s newpid=%d\n", sum, counter, heap, getpid() != self);
        // A grandchild, forked from a process that itself started by rewinding.
        pid_t grandchild = fork_checked();
        if (grandchild == 0) {
            counter += 10;
            printf("grandchild: counter=%d heap=%s\n", counter, heap);
            exit(7);
        }
        reap(grandchild, "child");
        exit(42);
    }
    reap(child, "parent");
    printf("parent: sum=%ld counter=%d heap=%s samepid=%d\n", sum, counter, heap, getpid() == self);

    // The system call number is an argument here, so the translator cannot tell that this
    // call creates a process.
    fflush(stdout);
    long raw = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (raw == 0) {
        printf("raw clone child: counter=%d\n", counter);
        exit(11);
    }
    reap((pid_t)raw, "raw clone");

    static volatile pid_t child_tid;
    struct clone3_args args = {.flags = 0x01000000 /* CLONE_CHILD_SETTID */, .exit_signal = SIGCHLD};
    args.child_tid = (uintptr_t)&child_tid;
    fflush(stdout);
    long made = clone3(&args);
    if (made == 0) {
        printf("clone3 child: counter=%d tid-stored=%d\n", counter, child_tid == getpid());
        exit(12);
    }
    reap((pid_t)made, "clone3");
    // The kernel has no pidfds. `clone3` says so, where `clone` would ignore the flag.
    args.flags = 0x1000 /* CLONE_PIDFD */;
    printf("clone3 with a pidfd: %s, tid-stored=%d\n", strerror((int)-clone3(&args)), child_tid != 0);

    pid_t pid = -1;
    char *echo_args[] = {argv[0], "echo", "spawned", "by", "posix_spawn", NULL};
    fflush(stdout);
    int err = posix_spawn(&pid, argv[0], NULL, NULL, echo_args, environ);
    printf("posix_spawn: %d\n", err);
    if (err == 0) reap(pid, "posix_spawn");
    char *missing[] = {"/no/such/program", NULL};
    err = posix_spawn(&pid, missing[0], NULL, NULL, missing, environ);
    printf("posix_spawn of a missing file: %s\n", strerror(err));

    fflush(stdout);
    int status = system("echo from system; exit 5");
    printf("system: exited=%d code=%d\n", WIFEXITED(status), WEXITSTATUS(status));
    FILE *pipe = popen("echo one; echo two", "r");
    char line[64];
    int lines = 0;
    while (pipe != NULL && fgets(line, sizeof line, pipe) != NULL) {
        lines++;
        printf("popen: %s", line);
    }
    printf("pclose: %d lines=%d\n", pipe != NULL ? pclose(pipe) : -1, lines);

    // A child still forks normally after the `vfork`-style ones.
    pid = fork_checked();
    if (pid == 0) {
        printf("overflow child: %ld\n", overflow(0));
        exit(1);
    }
    reap(pid, "overflow");

    printf("counter=%d heap=%s\n", counter, heap);
    fflush(stdout);
    char *exec_args[] = {argv[0], "echo", "after", "execv", NULL};
    execv(argv[0], exec_args);
    perror("execv");
    return 1;
}
