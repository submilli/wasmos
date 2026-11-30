/* Focused execve / execvp / shebang / CLOEXEC / signal-disposition conformance test.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void dummy_handler(int sig)
{
	(void)sig;
}

static void run_capture_exec(const char *label, void (*child_fn)(void))
{
	int p[2];
	if (pipe2(p, O_CLOEXEC) != 0) {
		perror("pipe2");
		exit(1);
	}
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		dup2(p[1], 1);
		close(p[0]);
		close(p[1]);
		child_fn();
		_exit(127);
	}
	close(p[1]);
	char buf[256] = {0};
	ssize_t n, total = 0;
	while ((n = read(p[0], buf + total, sizeof(buf) - 1 - (size_t)total)) > 0)
		total += n;
	close(p[0]);
	while (total > 0 && buf[total - 1] == '\n')
		buf[--total] = '\0';
	int st = 0;
	waitpid(pid, &st, 0);
	if (WIFEXITED(st))
		printf("%s: exit=%d out=\"%s\"\n", label, WEXITSTATUS(st), buf);
	else if (WIFSIGNALED(st))
		printf("%s: sig=%d out=\"%s\"\n", label, WTERMSIG(st), buf);
}

static void child_execve_argv_env(void)
{
	char *argv[] = {"sh", "-c", "echo $FOO:$BAR:$1:$2", "sh", "arg1", "arg2", NULL};
	char *envp[] = {"FOO=alpha", "BAR=beta", "PATH=/bin:/usr/bin", NULL};
	execve("/bin/sh", argv, envp);
}

static void child_shebang(void)
{
	char *argv[] = {"/usr/bin/greet", "world", NULL};
	char *envp[] = {"PATH=/bin:/usr/bin", NULL};
	execve("/usr/bin/greet", argv, envp);
}

static void child_execvp_path(void)
{
	setenv("PATH", "/no/such/dir:/tmp:/bin:/usr/bin", 1);
	char *argv[] = {"echo", "found_in_path", NULL};
	execvp("echo", argv);
}

static void child_fd_cloexec(void)
{
	int fd_keep = open("/dev/null", O_WRONLY);
	int fd_close = open("/dev/null", O_WRONLY | O_CLOEXEC);
	dup3(fd_keep, 6, 0);
	dup3(fd_close, 7, O_CLOEXEC);
	close(fd_keep);
	close(fd_close);
	char *argv[] = {
		"sh", "-c",
		"((echo ok >&6) 2>/dev/null && echo keep=open || echo keep=closed); "
		"((echo ok >&7) 2>/dev/null && echo cloexec=open || echo cloexec=closed)",
		NULL
	};
	char *envp[] = {"PATH=/bin:/usr/bin", NULL};
	execve("/bin/sh", argv, envp);
}

static void child_sig_ign_preserved(void)
{
	signal(SIGTERM, SIG_IGN);
	char *argv[] = {"sh", "-c", "kill -TERM $$; echo survived", NULL};
	char *envp[] = {"PATH=/bin:/usr/bin", NULL};
	execve("/bin/sh", argv, envp);
}

static void child_sig_caught_reset(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = dummy_handler;
	sigaction(SIGTERM, &sa, NULL);
	char *argv[] = {"sh", "-c", "kill -TERM $$; echo survived", NULL};
	char *envp[] = {"PATH=/bin:/usr/bin", NULL};
	execve("/bin/sh", argv, envp);
}

static void child_sigmask_preserved(void)
{
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigprocmask(SIG_BLOCK, &set, NULL);
	char *argv[] = {"sh", "-c", "kill -TERM $$; echo masked_ok", NULL};
	char *envp[] = {"PATH=/bin:/usr/bin", NULL};
	execve("/bin/sh", argv, envp);
}

static void check_exec_errors(void)
{
	char *argv[] = {"x", NULL};
	char *envp[] = {NULL};

	errno = 0;
	int r1 = execve("/no/such/binary", argv, envp);
	printf("err_enoent: r=%d err=%s\n", r1, strerror(errno));

	errno = 0;
	int r2 = execve("/tmp", argv, envp);
	printf("err_dir: r=%d err=%s\n", r2, strerror(errno));

	const char *bad = "/tmp/exec_not_bin";
	int fd = open(bad, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	write(fd, "not a binary or shebang\n", 24);
	close(fd);
	errno = 0;
	int r3 = execve(bad, argv, envp);
	int e3 = errno;
	unlink(bad);
	printf("err_enoexec: r=%d err=%s\n", r3, strerror(e3));
}

int main(void)
{
	run_capture_exec("execve_argv_env", child_execve_argv_env);
	run_capture_exec("execve_shebang", child_shebang);
	run_capture_exec("execvp_path", child_execvp_path);
	run_capture_exec("execve_cloexec", child_fd_cloexec);
	run_capture_exec("execve_sig_ign", child_sig_ign_preserved);
	run_capture_exec("execve_sig_dfl", child_sig_caught_reset);
	run_capture_exec("execve_sigmask", child_sigmask_preserved);
	check_exec_errors();
	return 0;
}
