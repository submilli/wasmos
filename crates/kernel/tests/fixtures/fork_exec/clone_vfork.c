/* Focused conformance test for vfork, clone flag combinations, clone3, and
 * runtime-dispatched syscall(SYS_clone, ...) / syscall(SYS_clone3, ...) on ABI v2.
 * Requires toolchain 0.2.11+ (postlink instruments linux.SYS__syscall as a fork site). */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_DETACHED
#define CLONE_DETACHED 0x00400000
#endif
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif

struct clone3_args {
	uint64_t flags;
	uint64_t pidfd;
	uint64_t child_tid;
	uint64_t parent_tid;
	uint64_t exit_signal;
	uint64_t stack;
	uint64_t stack_size;
	uint64_t tls;
	uint64_t set_tid;
	uint64_t set_tid_size;
	uint64_t cgroup;
};

#ifdef __wasm__
__attribute__((import_module("linux"), import_name("SYS_clone")))
extern long raw_sys_clone(long flags, long stack, long ptid, long tls, long ctid);
__attribute__((import_module("linux"), import_name("SYS_clone3")))
extern long raw_sys_clone3(long uargs, long size);
#endif

static int g_counter = 100;

static void reap_print(const char *label, pid_t pid)
{
	int st = 0;
	pid_t w = waitpid(pid, &st, 0);
	printf("%s: waited=%d exited=%d code=%d\n",
	       label, w == pid, WIFEXITED(st), WEXITSTATUS(st));
}

static void check_vfork(void)
{
	fflush(stdout);
	pid_t pid = vfork();
	if (pid < 0) {
		perror("vfork");
		exit(1);
	}
	if (pid == 0)
		_exit(17);
	reap_print("vfork_exit", pid);

	fflush(stdout);
	pid = vfork();
	if (pid < 0) {
		perror("vfork exec");
		exit(1);
	}
	if (pid == 0) {
		char *argv[] = {"true", NULL};
		char *envp[] = {NULL};
		execve("/bin/true", argv, envp);
		_exit(127);
	}
	reap_print("vfork_exec", pid);
}

/* Exercises runtime-dispatched SYS__syscall(SYS_clone, ...) across nested stack frames
 * and a non-fork syscall through the same generic wrapper. */
__attribute__((noinline))
static long clone_via_generic_depth(int depth, long acc, pid_t *out_pid)
{
	long local = acc * 3 + depth;
	if (depth > 0)
		return clone_via_generic_depth(depth - 1, acc + 2, out_pid) + local;

	volatile long nr_getpid = SYS_getpid;
	long self_before = syscall(nr_getpid);
	volatile long nr_clone = SYS_clone;
	fflush(stdout);
	long r = syscall(nr_clone, (long)SIGCHLD, 0L, 0L, 0L, 0L);
	if (r < 0) {
		perror("syscall(SYS_clone)");
		exit(1);
	}
	*out_pid = (pid_t)r;
	if (r == 0) {
		g_counter += 7;
		long self_child = syscall(nr_getpid);
		if (self_child == self_before)
			_exit(99);
	}
	return local;
}

static void check_raw_clone_generic_and_const(void)
{
	pid_t pid = -1;
	long sum = clone_via_generic_depth(5, 4, &pid);
	if (pid == 0)
		_exit((g_counter == 107 && sum == 177) ? 23 : 98);
	reap_print("clone_generic_sigchld", pid);
	printf("clone_generic_parent: sum=%ld counter=%d\n", sum, g_counter);

	/* Direct linux.SYS_clone import with SIGCHLD and null stack. */
	fflush(stdout);
#ifdef __wasm__
	long r = raw_sys_clone((long)SIGCHLD, 0L, 0L, 0L, 0L);
#else
	long r = syscall(SYS_clone, (long)SIGCHLD, 0L, 0L, 0L, 0L);
#endif
	if (r < 0) {
		perror("direct SYS_clone");
		exit(1);
	}
	if (r == 0)
		_exit(29);
	reap_print("clone_direct_sigchld", (pid_t)r);
}

static void check_clone_tid_flags_and_vfork_flags(void)
{
	volatile int ptid = -1;
	volatile int ctid = -1;
	pid_t parent_pid = getpid();
	long tid_flags = SIGCHLD | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;

	fflush(stdout);
	volatile long nr_clone = SYS_clone;
	long r = syscall(nr_clone, tid_flags, 0L, (long)&ptid, 0L, (long)&ctid);
	if (r < 0) {
		perror("clone tid flags");
		exit(1);
	}
	if (r == 0) {
		pid_t me = getpid();
		_exit((ctid == me && getppid() == parent_pid) ? 31 : 97);
	}
	reap_print("clone_tid_flags", (pid_t)r);
	printf("clone_tid_parent: ptid_ok=%d ctid_untouched=%d\n",
	       ptid == (int)r, ctid == -1);

	/* CLONE_VFORK | SIGCHLD without CLONE_VM, null stack -> fork. */
	fflush(stdout);
	r = syscall(nr_clone, (long)(CLONE_VFORK | SIGCHLD), 0L, 0L, 0L, 0L);
	if (r < 0) {
		perror("clone CLONE_VFORK");
		exit(1);
	}
	if (r == 0)
		_exit(33);
	reap_print("clone_vfork_only", (pid_t)r);

	/* CLONE_VM | CLONE_VFORK | SIGCHLD with null stack -> fork + execve. */
	fflush(stdout);
	r = syscall(nr_clone, (long)(CLONE_VM | CLONE_VFORK | SIGCHLD), 0L, 0L, 0L, 0L);
	if (r < 0) {
		perror("clone CLONE_VM|CLONE_VFORK");
		exit(1);
	}
	if (r == 0) {
		char *argv[] = {"true", NULL};
		char *envp[] = {NULL};
		execve("/bin/true", argv, envp);
		_exit(127);
	}
	reap_print("clone_vm_vfork_null_stack", (pid_t)r);
}

static void expect_clone_enosys(const char *label, unsigned long flags, void *stack, int *ptid)
{
	volatile long nr_clone = SYS_clone;
	errno = 0;
	long r = syscall(nr_clone, (long)flags, (long)stack, (long)ptid, 0L, 0L);
	printf("clone_refuse_%s: r=%ld enosys=%d\n", label, r, errno == ENOSYS);
}

static void check_clone_refusals(void)
{
	static char fake_stack[4096];
	void *stack_top = fake_stack + sizeof(fake_stack);

	/* CLONE_PIDFD works in clone(2), refuses CLONE_PARENT_SETTID (EINVAL), and checks EFAULT. */
	volatile int pidfd = -77;
	volatile long nr_clone = SYS_clone;
	errno = 0;
	long bad_comb = syscall(nr_clone, (long)(CLONE_PIDFD | CLONE_PARENT_SETTID | SIGCHLD), 0L, (long)&pidfd, 0L, 0L);
	printf("clone_pidfd_ptid_einval: r=%ld match=%d untouched=%d\n", bad_comb, errno == EINVAL, pidfd == -77);
	errno = 0;
	long bad_null = syscall(nr_clone, (long)(CLONE_PIDFD | SIGCHLD), 0L, 0L, 0L, 0L);
	printf("clone_pidfd_null_efault: r=%ld match=%d\n", bad_null, errno == EFAULT);

	fflush(stdout);
	long r = syscall(nr_clone, (long)(CLONE_PIDFD | SIGCHLD), 0L, (long)&pidfd, 0L, 0L);
	if (r < 0) {
		perror("clone CLONE_PIDFD");
		exit(1);
	}
	if (r == 0)
		_exit(pidfd == -77 ? 37 : 95);
	siginfo_t si;
	memset(&si, 0, sizeof(si));
	int wr = waitid((idtype_t)3 /* P_PIDFD */, (id_t)pidfd, &si, WEXITED);
	printf("clone_pidfd: fd_ok=%d waited=%d pid_ok=%d code=%d\n",
	       pidfd >= 0, wr == 0, si.si_pid == (pid_t)r, si.si_status);
	close(pidfd);

	expect_clone_enosys("vm_vfork_stack", CLONE_VM | CLONE_VFORK | SIGCHLD, stack_top, NULL);
	expect_clone_enosys("fork_stack", SIGCHLD, stack_top, NULL);
	expect_clone_enosys("vm_without_vfork", CLONE_VM | SIGCHLD, NULL, NULL);
	expect_clone_enosys("newns", CLONE_NEWNS | SIGCHLD, NULL, NULL);
	expect_clone_enosys("newuser", CLONE_NEWUSER | SIGCHLD, NULL, NULL);
	expect_clone_enosys("newpid", CLONE_NEWPID | SIGCHLD, NULL, NULL);
	expect_clone_enosys("files", CLONE_FILES | SIGCHLD, NULL, NULL);
	expect_clone_enosys("fs", CLONE_FS | SIGCHLD, NULL, NULL);
	expect_clone_enosys("sighand", CLONE_SIGHAND | SIGCHLD, NULL, NULL);
	expect_clone_enosys("settls", CLONE_SETTLS | SIGCHLD, NULL, NULL);
	expect_clone_enosys("thread", CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, stack_top, NULL);
	expect_clone_enosys("no_sig", 0, NULL, NULL);
	expect_clone_enosys("vm_vfork_no_sig", CLONE_VM | CLONE_VFORK, NULL, NULL);
	expect_clone_enosys("sigusr1", SIGUSR1, NULL, NULL);
}

static void expect_clone3_err(const char *label, const void *uargs, size_t size, int want_errno)
{
	volatile long nr_clone3 = SYS_clone3;
	errno = 0;
	long r = syscall(nr_clone3, (long)uargs, (long)size);
	printf("clone3_err_%s: r=%ld match=%d\n", label, r, errno == want_errno);
}

static void check_clone3(void)
{
	volatile long nr_clone3 = SYS_clone3;

	/* Plain clone3 (88-byte v2 struct) + nested fork inside child. */
	struct clone3_args args;
	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGCHLD;
	fflush(stdout);
	long r = syscall(nr_clone3, (long)&args, (long)sizeof(args));
	if (r < 0) {
		perror("clone3 plain");
		exit(1);
	}
	if (r == 0) {
		pid_t grand = fork();
		if (grand < 0)
			_exit(99);
		if (grand == 0)
			_exit(11);
		int gst = 0;
		waitpid(grand, &gst, 0);
		_exit(WIFEXITED(gst) ? WEXITSTATUS(gst) + 30 : 98);
	}
	reap_print("clone3_plain_nested", (pid_t)r);

	/* 64-byte v0 struct via direct linux.SYS_clone3 import, and 128-byte zero-padded via SYS__syscall. */
	fflush(stdout);
#ifdef __wasm__
	r = raw_sys_clone3((long)&args, 64L);
#else
	r = syscall(SYS_clone3, (long)&args, 64L);
#endif
	if (r < 0) {
		perror("clone3 v0");
		exit(1);
	}
	if (r == 0)
		_exit(43);
	reap_print("clone3_direct_size64", (pid_t)r);

	unsigned char ext[128];
	memset(ext, 0, sizeof(ext));
	memcpy(ext, &args, sizeof(args));
	fflush(stdout);
	r = syscall(nr_clone3, (long)ext, (long)sizeof(ext));
	if (r < 0) {
		perror("clone3 size128");
		exit(1);
	}
	if (r == 0)
		_exit(45);
	reap_print("clone3_size128", (pid_t)r);

	/* clone3 with TID flags + CLONE_VM | CLONE_VFORK on null stack. */
	volatile int ptid = -1;
	volatile int ctid = -1;
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_VM | CLONE_VFORK | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
	args.exit_signal = SIGCHLD;
	args.parent_tid = (uintptr_t)&ptid;
	args.child_tid = (uintptr_t)&ctid;
	fflush(stdout);
	r = syscall(nr_clone3, (long)&args, (long)sizeof(args));
	if (r < 0) {
		perror("clone3 vfork+tids");
		exit(1);
	}
	if (r == 0)
		_exit((ctid == getpid()) ? 47 : 96);
	reap_print("clone3_vfork_tids", (pid_t)r);
	printf("clone3_tids_parent: ptid_ok=%d ctid_untouched=%d\n",
	       ptid == (int)r, ctid == -1);

	/* clone3 with CLONE_PIDFD + CLONE_PARENT_SETTID. */
	volatile int c3_pidfd = -1;
	ptid = -1;
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD | CLONE_PARENT_SETTID;
	args.pidfd = (uintptr_t)&c3_pidfd;
	args.parent_tid = (uintptr_t)&ptid;
	args.exit_signal = SIGCHLD;
	fflush(stdout);
	r = syscall(nr_clone3, (long)&args, (long)sizeof(args));
	if (r < 0) {
		perror("clone3 CLONE_PIDFD");
		exit(1);
	}
	if (r == 0)
		_exit(49);
	siginfo_t c3_si;
	memset(&c3_si, 0, sizeof(c3_si));
	int c3_wr = waitid((idtype_t)3 /* P_PIDFD */, (id_t)c3_pidfd, &c3_si, WEXITED);
	printf("clone3_pidfd: fd_ok=%d ptid_ok=%d waited=%d code=%d\n",
	       c3_pidfd >= 0, ptid == (int)r, c3_wr == 0, c3_si.si_status);
	close(c3_pidfd);

	/* Refused (ENOSYS) clone3 cases. */
	static char fake_stack[4096];
	memset(&args, 0, sizeof(args));
	args.flags = CLONE_VM | CLONE_VFORK;
	args.exit_signal = SIGCHLD;
	args.stack = (uintptr_t)fake_stack;
	args.stack_size = sizeof(fake_stack);
	expect_clone3_err("vfork_stack", &args, sizeof(args), ENOSYS);

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_VM;
	args.exit_signal = SIGCHLD;
	expect_clone3_err("vm_only", &args, sizeof(args), ENOSYS);

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_PIDFD;
	args.exit_signal = SIGCHLD;
	expect_clone3_err("pidfd_null", &args, sizeof(args), EFAULT);

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_NEWNS;
	args.exit_signal = SIGCHLD;
	expect_clone3_err("newns", &args, sizeof(args), ENOSYS);

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_INTO_CGROUP;
	args.exit_signal = SIGCHLD;
	args.cgroup = 3;
	expect_clone3_err("cgroup", &args, sizeof(args), ENOSYS);

	memset(&args, 0, sizeof(args));
	args.exit_signal = 0;
	expect_clone3_err("no_sig", &args, sizeof(args), ENOSYS);

	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGUSR1;
	expect_clone3_err("sigusr1", &args, sizeof(args), ENOSYS);

	pid_t want_tid = 42;
	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGCHLD;
	args.set_tid = (uintptr_t)&want_tid;
	args.set_tid_size = 1;
	expect_clone3_err("set_tid", &args, sizeof(args), ENOSYS);

	/* Malformed (Linux EINVAL / E2BIG / EFAULT) clone3 cases. */
	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGCHLD;
	expect_clone3_err("size56", &args, 56, EINVAL);
	expect_clone3_err("size4097", &args, 4097, E2BIG);

	ext[95] = 1;
	expect_clone3_err("nonzero_tail", ext, 96, E2BIG);

	memset(&args, 0, sizeof(args));
	args.flags = SIGCHLD;
	args.exit_signal = SIGCHLD;
	expect_clone3_err("sig_in_flags", &args, sizeof(args), EINVAL);

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_DETACHED;
	args.exit_signal = SIGCHLD;
	expect_clone3_err("detached", &args, sizeof(args), EINVAL);

	memset(&args, 0, sizeof(args));
	args.exit_signal = SIGCHLD;
	args.stack = (uintptr_t)fake_stack;
	args.stack_size = 0;
	expect_clone3_err("stack_no_size", &args, sizeof(args), EINVAL);

	expect_clone3_err("null_uargs", NULL, sizeof(args), EFAULT);
}

int main(void)
{
	check_vfork();
	check_raw_clone_generic_and_const();
	check_clone_tid_flags_and_vfork_flags();
	check_clone_refusals();
	check_clone3();
	return 0;
}
