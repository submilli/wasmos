/* Portable POSIX spawn / posix_spawnp / system / popen conformance test.
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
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

static void report_status(const char *what, int status)
{
	if (WIFEXITED(status))
		printf("%s: exit %d\n", what, WEXITSTATUS(status));
	else if (WIFSIGNALED(status))
		printf("%s: signal %d\n", what, WTERMSIG(status));
	else
		printf("%s: status %#x\n", what, status);
}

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
	while ((n = read(p[0], buf + total, sizeof buf - 1 - (size_t)total)) > 0) total += n;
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

	report_status("system true", system("true"));
	report_status("system exit 3", system("exit 3"));

	run_capture("dup2", "/bin/echo", (char *[]){"echo", "hello", "spawn", 0}, 0, 0, 0);

	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, 1, "/tmp/spawn_posix_out.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ec = posix_spawn(&pid, "/bin/sh", &fa, 0, (char *[]){"sh", "-c", "echo opened", 0}, environ);
	posix_spawn_file_actions_destroy(&fa);
	if (ec) printf("open: spawn failed: %s\n", strerror(ec));
	else {
		char buf[64] = {0};
		int fd;
		waitpid(pid, &status, 0);
		fd = open("/tmp/spawn_posix_out.txt", O_RDONLY);
		read(fd, buf, sizeof buf - 1);
		close(fd);
		unlink("/tmp/spawn_posix_out.txt");
		printf("open: %s", buf);
	}

	{
		char before[256], after[256];
		getcwd(before, sizeof before);
		posix_spawn_file_actions_init(&fa);
		posix_spawn_file_actions_addchdir_np(&fa, "/tmp");
		run_capture("chdir", "/bin/pwd", (char *[]){"pwd", 0}, &fa, 0, 0);
		getcwd(after, sizeof after);
		printf("parent cwd: %s\n", strcmp(before, after) ? "changed" : "unchanged");
	}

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

	ec = posix_spawn(&pid, "/no/such/program", 0, 0, (char *[]){"x", 0}, environ);
	printf("missing: %s\n", strerror(ec));
	printf("children left: %s\n", waitpid(-1, &status, WNOHANG) < 0 && errno == ECHILD ? "none" : "some");

	setenv("PATH", "/no/such/dir:/tmp:/bin", 1);
	run_capture("spawnp", "echo", (char *[]){"echo", "found", 0}, 0, 0, 1);
	ec = posix_spawnp(&pid, "no-such-program", 0, 0, (char *[]){"x", 0}, environ);
	printf("spawnp missing: %s\n", strerror(ec));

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

	posix_spawnattr_init(&attr);
	posix_spawnattr_setsigmask(&attr, &set);
	posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
	ec = posix_spawn(&pid, "/bin/sh", 0, &attr, (char *[]){"sh", "-c", "kill -TERM $$; exit 7", 0}, environ);
	posix_spawnattr_destroy(&attr);
	if (!ec) { waitpid(pid, &status, 0); report_status("sigmask", status); }

	{
		char buf[64] = {0};
		FILE *f = popen("echo popen read", "r");
		fgets(buf, sizeof buf, f);
		report_status("popen r", pclose(f));
		printf("popen r: %s", buf);
		f = popen("read line; echo \"got $line\" > /tmp/spawn_posix_popen.txt", "w");
		fputs("popen write\n", f);
		report_status("popen w", pclose(f));
		f = fopen("/tmp/spawn_posix_popen.txt", "r");
		fgets(buf, sizeof buf, f);
		fclose(f);
		unlink("/tmp/spawn_posix_popen.txt");
		printf("popen w: %s", buf);
	}
	return 0;
}
