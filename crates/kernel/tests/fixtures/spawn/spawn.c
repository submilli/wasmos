/* SYS_spawn through libc (docs/abi.md section 9): posix_spawn, posix_spawnp, system and popen.
 *
 * Runs with busybox installed as /bin/sh and its applets. Nothing here calls fork, so postlink
 * instruments nothing: the module has no FORK_INSTRUMENTED flag and no SYS_fork import. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* The raw import, for argument checks libc never triggers. */
__attribute__((__import_module__("linux"), __import_name__("SYS_spawn")))
long raw_spawn(long path, long argv, long envp, long args);

struct spawn_args {
	unsigned long long size, flags, actions, actions_len, sigmask, sigdefault;
	int pgroup;
	unsigned reserved;
	unsigned char tail[8];
};

struct spawn_action {
	unsigned op;
	int fd, newfd, oflag;
	unsigned mode, reserved;
	unsigned long long path;
};

static void raw(const char *what, struct spawn_args *a)
{
	char *argv[] = {"true", 0};
	int status;
	long r = raw_spawn((long)"/bin/true", (long)argv, 0, (long)a);
	if (r > 0) {
		waitpid(r, &status, 0);
		printf("raw %s: ok\n", what);
	} else {
		printf("raw %s: %s\n", what, strerror(-r));
	}
}

static void raw_checks(void)
{
	struct spawn_action act = {.op = 1, .fd = 99};
	struct spawn_args a;

	raw("null args", 0);
	a = (struct spawn_args){.size = 56};
	raw("size 56", &a);
	a = (struct spawn_args){.size = 16};
	raw("size 16", &a);
	a = (struct spawn_args){.size = 4};
	raw("size 4", &a);
	a = (struct spawn_args){.size = 64};
	raw("size 64, zero tail", &a);
	a.tail[3] = 1;
	raw("size 64, nonzero tail", &a);
	a = (struct spawn_args){.size = 1 << 20};
	raw("size 1M", &a);
	a = (struct spawn_args){.size = 56, .reserved = 1};
	raw("reserved", &a);
	a = (struct spawn_args){.size = 56, .flags = POSIX_SPAWN_USEVFORK};
	raw("usevfork", &a);
	a = (struct spawn_args){.size = 56, .flags = POSIX_SPAWN_SETPGROUP, .pgroup = 12345};
	raw("pgroup elsewhere", &a);
	a = (struct spawn_args){.size = 56, .flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSID};
	raw("setpgroup with setsid", &a);
	a = (struct spawn_args){.size = 56, .actions = (unsigned long)&act, .actions_len = 1};
	raw("close of a closed fd", &a);
	act.op = 9;
	raw("unknown action", &a);
	act = (struct spawn_action){.op = 2, .fd = 99, .newfd = 3};
	raw("dup2 of a closed fd", &a);
	act = (struct spawn_action){.op = 1, .reserved = 1};
	raw("action reserved", &a);
	a.actions_len = 1 << 20;
	raw("too many actions", &a);
}

static void report_status(const char *what, int status)
{
	if (WIFEXITED(status))
		printf("%s: exit %d\n", what, WEXITSTATUS(status));
	else if (WIFSIGNALED(status))
		printf("%s: signal %d\n", what, WTERMSIG(status));
	else
		printf("%s: status %#x\n", what, status);
}

/* Spawn argv with stdout on a pipe, wait, and print what it wrote and how it ended. */
static void run_capture(const char *what, const char *path, char *const argv[],
                        posix_spawn_file_actions_t *extra, const posix_spawnattr_t *attr, int use_p)
{
	int p[2], status, ec;
	pid_t pid;
	char buf[256];
	ssize_t n, total = 0;
	posix_spawn_file_actions_t fa, *fap = extra ? extra : &fa;

	if (pipe2(p, O_CLOEXEC)) { perror("pipe2"); exit(1); }
	if (!extra) posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(fap, p[1], 1);
	ec = use_p ? posix_spawnp(&pid, path, fap, attr, argv, environ)
	           : posix_spawn(&pid, path, fap, attr, argv, environ);
	posix_spawn_file_actions_destroy(fap);
	close(p[1]);
	if (ec) {
		printf("%s: spawn failed: %s\n", what, strerror(ec));
		close(p[0]);
		return;
	}
	while ((n = read(p[0], buf + total, sizeof buf - 1 - total)) > 0) total += n;
	close(p[0]);
	buf[total] = 0;
	if (total && buf[total - 1] == '\n') buf[total - 1] = 0;
	waitpid(pid, &status, 0);
	printf("%s: \"%s\"\n", what, buf);
	report_status(what, status);
}

int main(void)
{
	int status, ec;
	pid_t pid;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t attr;
	sigset_t set;

	/* system() and its exit status. */
	report_status("system true", system("true"));
	report_status("system exit 3", system("exit 3"));

	/* dup2 action: the child's stdout is our pipe. */
	run_capture("dup2", "/bin/echo", (char *[]){"echo", "hello", "spawn", 0}, 0, 0, 0);

	/* open action, then read the file back. */
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, 1, "/tmp/out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ec = posix_spawn(&pid, "/bin/sh", &fa, 0, (char *[]){"sh", "-c", "echo opened", 0}, environ);
	posix_spawn_file_actions_destroy(&fa);
	if (ec) printf("open: spawn failed: %s\n", strerror(ec));
	else {
		char buf[64] = {0};
		int fd;
		waitpid(pid, &status, 0);
		fd = open("/tmp/out.txt", O_RDONLY);
		read(fd, buf, sizeof buf - 1);
		close(fd);
		printf("open: %s", buf);
	}

	/* chdir action: the child starts in /tmp, we stay where we are. */
	{
		char before[256], after[256];
		getcwd(before, sizeof before);
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addchdir_np(&fa, "/tmp");
		run_capture("chdir", "/bin/pwd", (char *[]){"pwd", 0}, &fa, 0, 0);
		getcwd(after, sizeof after);
		printf("parent cwd: %s\n", strcmp(before, after) ? "changed" : "unchanged");
	}

	/* A close-on-exec descriptor is closed in the child, after the actions; any other one is
	 * inherited. */
	for (int cloexec = 0; cloexec < 2; cloexec++) {
		int p[2];
		pipe(p);
		dup3(p[1], 5, cloexec ? O_CLOEXEC : 0);
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
		ec = posix_spawn(&pid, "/bin/sh", &fa, 0, (char *[]){"sh", "-c", "echo x >&5", 0}, environ);
		posix_spawn_file_actions_destroy(&fa);
		close(5);
		close(p[1]);
		if (ec) printf("cloexec=%d: spawn failed: %s\n", cloexec, strerror(ec));
		else {
			waitpid(pid, &status, 0);
			printf("cloexec=%d: fd 5 %s in the child\n", cloexec,
			       WIFEXITED(status) && WEXITSTATUS(status) == 0 ? "open" : "closed");
		}
		close(p[0]);
	}

	/* Errors are synchronous and create no process. */
	ec = posix_spawn(&pid, "/no/such/program", 0, 0, (char *[]){"x", 0}, environ);
	printf("missing: %s\n", strerror(ec));
	ec = posix_spawn(&pid, "/tmp/out.txt", 0, 0, (char *[]){"x", 0}, environ);
	printf("not wasm: %s\n", strerror(ec));
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addchdir_np(&fa, "/no/such/dir");
	ec = posix_spawn(&pid, "/bin/true", &fa, 0, (char *[]){"true", 0}, environ);
	posix_spawn_file_actions_destroy(&fa);
	printf("bad chdir: %s\n", strerror(ec));
	posix_spawnattr_init(&attr);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDPARAM);
	ec = posix_spawn(&pid, "/bin/true", 0, &attr, (char *[]){"true", 0}, environ);
	posix_spawnattr_destroy(&attr);
	printf("bad flag: %s\n", strerror(ec));
	printf("children left: %s\n", waitpid(-1, &status, WNOHANG) < 0 && errno == ECHILD ? "none" : "some");

	/* posix_spawnp searches PATH, stepping over directories that lack the program. */
	setenv("PATH", "/no/such/dir:/tmp:/bin", 1);
	run_capture("spawnp", "echo", (char *[]){"echo", "found", 0}, 0, 0, 1);
	ec = posix_spawnp(&pid, "no-such-program", 0, 0, (char *[]){"x", 0}, environ);
	printf("spawnp missing: %s\n", strerror(ec));

	/* An ignored signal stays ignored in the child; POSIX_SPAWN_SETSIGDEF resets it. */
	signal(SIGTERM, SIG_IGN);
	ec = posix_spawn(&pid, "/bin/sh", 0, 0, (char *[]){"sh", "-c", "kill -TERM $$; exit 7", 0}, environ);
	if (!ec) { waitpid(pid, &status, 0); report_status("ignored", status); }
	posix_spawnattr_init(&attr);
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	posix_spawnattr_setsigdefault(&attr, &set);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF);
	ec = posix_spawn(&pid, "/bin/sh", 0, &attr, (char *[]){"sh", "-c", "kill -TERM $$; exit 7", 0}, environ);
	posix_spawnattr_destroy(&attr);
	if (!ec) { waitpid(pid, &status, 0); report_status("sigdef", status); }
	signal(SIGTERM, SIG_DFL);

	/* POSIX_SPAWN_SETSIGMASK: a blocked SIGTERM stays pending in the child. */
	posix_spawnattr_init(&attr);
	posix_spawnattr_setsigmask(&attr, &set);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
	ec = posix_spawn(&pid, "/bin/sh", 0, &attr, (char *[]){"sh", "-c", "kill -TERM $$; exit 7", 0}, environ);
	posix_spawnattr_destroy(&attr);
	if (!ec) { waitpid(pid, &status, 0); report_status("sigmask", status); }

	/* POSIX_SPAWN_SETPGROUP and POSIX_SPAWN_SETSID, seen from the parent while the child
	 * waits for us on a pipe. */
	{
		int p[2];
		short flags[2] = {POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETSID};
		const char *names[2] = {"setpgroup", "setsid"};
		for (int i = 0; i < 2; i++) {
			pipe(p);
			posix_spawn_file_actions_init(&fa);
			posix_spawn_file_actions_adddup2(&fa, p[0], 0);
			posix_spawn_file_actions_addclose(&fa, p[1]);
			posix_spawnattr_init(&attr);
			posix_spawnattr_setflags(&attr, flags[i]);
			posix_spawnattr_setpgroup(&attr, 0);
			ec = posix_spawn(&pid, "/bin/sh", &fa, &attr, (char *[]){"sh", "-c", "read x", 0}, environ);
			posix_spawn_file_actions_destroy(&fa);
			posix_spawnattr_destroy(&attr);
			close(p[0]);
			if (ec) { printf("%s: spawn failed: %s\n", names[i], strerror(ec)); close(p[1]); continue; }
			printf("%s: pgid %s, sid %s\n", names[i],
			       getpgid(pid) == pid ? "own" : getpgid(pid) == getpgrp() ? "ours" : "other",
			       getsid(pid) == pid ? "own" : getsid(pid) == getsid(0) ? "ours" : "other");
			close(p[1]);
			waitpid(pid, &status, 0);
		}
	}

	/* popen in both directions. */
	{
		char buf[64] = {0};
		FILE *f = popen("echo popen read", "r");
		fgets(buf, sizeof buf, f);
		report_status("popen r", pclose(f));
		printf("popen r: %s", buf);
		f = popen("read line; echo \"got $line\" > /tmp/popen.txt", "w");
		fputs("popen write\n", f);
		report_status("popen w", pclose(f));
		f = fopen("/tmp/popen.txt", "r");
		fgets(buf, sizeof buf, f);
		fclose(f);
		printf("popen w: %s", buf);
	}

	raw_checks();
	return 0;
}
