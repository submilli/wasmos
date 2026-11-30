/* Focused multi-process signal conformance test:
 * SIGCHLD on child exit, sigprocmask & SIG_IGN across fork, SIGPIPE caught/ignored,
 * and cross-process kill(pid, SIGUSR1) with SA_SIGINFO (si_pid).
 * Output is deterministic and identical on aarch64-linux-musl and wasm64-submilli-linux-musl. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t got_sigchld;
static volatile sig_atomic_t got_sigpipe;
static volatile sig_atomic_t got_usr1;
static volatile sig_atomic_t usr1_sender_matches;
static pid_t expected_sender;

static void on_sigchld(int sig)
{
	(void)sig;
	got_sigchld = 1;
}

static void on_sigpipe(int sig)
{
	(void)sig;
	got_sigpipe = 1;
}

static void on_usr1_info(int sig, siginfo_t *si, void *uc)
{
	(void)sig;
	(void)uc;
	got_usr1 = 1;
	if (si && si->si_pid == expected_sender)
		usr1_sender_matches = 1;
}

int main(void)
{
	/* 1. SIGCHLD delivered when child exits */
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigchld;
	sigaction(SIGCHLD, &sa, NULL);

	fflush(stdout);
	pid_t c = fork();
	if (c == 0)
		_exit(5);
	int st = 0;
	while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
	printf("sigchld: caught=%d exit=%d\n", (int)got_sigchld, WEXITSTATUS(st));
	signal(SIGCHLD, SIG_DFL);

	/* 2. Blocked signal mask is inherited across fork */
	sigset_t blk, prev;
	sigemptyset(&blk);
	sigaddset(&blk, SIGUSR2);
	sigprocmask(SIG_BLOCK, &blk, &prev);

	fflush(stdout);
	c = fork();
	if (c == 0) {
		sigset_t cur;
		sigprocmask(SIG_SETMASK, NULL, &cur);
		int blocked = sigismember(&cur, SIGUSR2);
		_exit(blocked == 1 ? 0 : 1);
	}
	waitpid(c, &st, 0);
	sigprocmask(SIG_SETMASK, &prev, NULL);
	printf("fork_sigmask: inherited=%d\n", WIFEXITED(st) && WEXITSTATUS(st) == 0);

	/* 3. SIGPIPE ignored yields EPIPE; SIGPIPE caught runs handler and yields EPIPE */
	int p[2];
	pipe(p);
	close(p[0]);
	signal(SIGPIPE, SIG_IGN);
	errno = 0;
	ssize_t wr1 = write(p[1], "x", 1);
	printf("sigpipe_ign: r=%zd epipe=%d\n", wr1, errno == EPIPE);

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sigpipe;
	sigaction(SIGPIPE, &sa, NULL);
	errno = 0;
	ssize_t wr2 = write(p[1], "x", 1);
	printf("sigpipe_caught: r=%zd epipe=%d handler=%d\n",
	       wr2, errno == EPIPE, (int)got_sigpipe);
	close(p[1]);
	signal(SIGPIPE, SIG_DFL);

	/* 4. Parent sends SIGUSR1 to child; child verifies SA_SIGINFO si_pid == parent */
	int ready[2];
	pipe(ready);
	pid_t parent_pid = getpid();
	fflush(stdout);
	c = fork();
	if (c == 0) {
		close(ready[0]);
		expected_sender = parent_pid;
		memset(&sa, 0, sizeof(sa));
		sa.sa_sigaction = on_usr1_info;
		sa.sa_flags = SA_SIGINFO;
		sigaction(SIGUSR1, &sa, NULL);
		write(ready[1], "R", 1);
		close(ready[1]);
		while (!got_usr1)
			pause();
		_exit(usr1_sender_matches ? 0 : 2);
	}
	close(ready[1]);
	char ch = 0;
	read(ready[0], &ch, 1);
	close(ready[0]);
	kill(c, SIGUSR1);
	waitpid(c, &st, 0);
	printf("kill_siginfo: ok=%d\n", WIFEXITED(st) && WEXITSTATUS(st) == 0);
	return 0;
}
