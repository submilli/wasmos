/* Focused fork/wait/pipe/fd inheritance conformance test.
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

static int global_val = 100;

static void check_exit_codes(void)
{
	const int codes[] = {0, 1, 7, 42, 255};
	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
		fflush(stdout);
		pid_t pid = fork();
		if (pid < 0) {
			perror("fork");
			exit(1);
		}
		if (pid == 0)
			_exit(codes[i]);
		int st = 0;
		pid_t w = waitpid(pid, &st, 0);
		printf("exit %d: waited=%d exited=%d code=%d\n",
		       codes[i], w == pid, WIFEXITED(st), WEXITSTATUS(st));
	}
}

static void check_memory_isolation(void)
{
	int stack_val = 10;
	int *heap_val = malloc(sizeof(int));
	*heap_val = 200;
	global_val = 100;

	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		stack_val = 99;
		*heap_val = 999;
		global_val = 888;
		_exit((stack_val == 99 && *heap_val == 999 && global_val == 888) ? 0 : 1);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	printf("mem_isolation: child=%d parent_ok=%d\n",
	       WIFEXITED(st) && WEXITSTATUS(st) == 0,
	       stack_val == 10 && *heap_val == 200 && global_val == 100);
	free(heap_val);
}

static void check_signal_termination(void)
{
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		raise(SIGKILL);
		_exit(99);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	printf("sigkill: signaled=%d sig=%d\n", WIFSIGNALED(st), WTERMSIG(st));
}

static void check_pipe_and_cloexec_across_fork(void)
{
	int p2c[2], c2p[2];
	if (pipe2(p2c, O_CLOEXEC) != 0 || pipe(c2p) != 0) {
		perror("pipe");
		exit(1);
	}
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		close(p2c[1]);
		close(c2p[0]);
		char buf[32] = {0};
		ssize_t n = read(p2c[0], buf, sizeof(buf) - 1);
		if (n > 0 && strcmp(buf, "ping") == 0)
			write(c2p[1], "pong", 4);
		close(p2c[0]);
		close(c2p[1]);
		_exit(0);
	}
	close(p2c[0]);
	close(c2p[1]);
	write(p2c[1], "ping", 4);
	close(p2c[1]);
	char reply[32] = {0};
	ssize_t n = read(c2p[0], reply, sizeof(reply) - 1);
	ssize_t eof = read(c2p[0], reply + (n > 0 ? n : 0), 1);
	close(c2p[0]);
	int st = 0;
	waitpid(pid, &st, 0);
	printf("pipe_fork: reply=%s eof=%zd exit=%d\n", reply, eof, WEXITSTATUS(st));
}

static void check_shared_file_offset(void)
{
	const char *path = "/tmp/fork_basic_off.txt";
	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		perror("open");
		exit(1);
	}
	write(fd, "hello", 5);
	fflush(stdout);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		write(fd, "-world", 6);
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	off_t pos = lseek(fd, 0, SEEK_CUR);
	lseek(fd, 0, SEEK_SET);
	char buf[32] = {0};
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	unlink(path);
	printf("shared_offset: pos=%lld data=%s len=%zd\n", (long long)pos, buf, n);
}

static void check_nested_fork_tree(void)
{
	fflush(stdout);
	pid_t child = fork();
	if (child < 0) {
		perror("fork");
		exit(1);
	}
	if (child == 0) {
		pid_t grand = fork();
		if (grand < 0)
			_exit(99);
		if (grand == 0)
			_exit(13);
		int gst = 0;
		waitpid(grand, &gst, 0);
		_exit(WIFEXITED(gst) ? WEXITSTATUS(gst) + 20 : 98);
	}
	int cst = 0;
	waitpid(child, &cst, 0);
	int no_more = waitpid(-1, &cst, WNOHANG);
	printf("fork_tree: code=%d echild=%d\n", WEXITSTATUS(cst), no_more == -1 && errno == ECHILD);
}

int main(void)
{
	check_exit_codes();
	check_memory_isolation();
	check_signal_termination();
	check_pipe_and_cloexec_across_fork();
	check_shared_file_offset();
	check_nested_fork_tree();
	return 0;
}
