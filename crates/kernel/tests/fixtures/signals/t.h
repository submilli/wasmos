/* Helpers for the signal test programs. Output goes through write() only: stdio is not safe
 * to use from a handler that may have interrupted it. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

static void say(const char *s)
{
	write(1, s, strlen(s));
}

/* Print "label value\n". */
static void sayn(const char *label, long v)
{
	char buf[32];
	int i = 30;
	int neg = v < 0;
	unsigned long u = neg ? -(unsigned long)v : (unsigned long)v;
	buf[31] = '\n';
	do {
		buf[i--] = (char)('0' + u % 10);
		u /= 10;
	} while (u);
	if (neg)
		buf[i--] = '-';
	say(label);
	say(" ");
	write(1, buf + i + 1, (size_t)(31 - i));
}

/* Is `sig` in the thread's current signal mask? */
static int blocked(int sig)
{
	sigset_t cur;
	sigprocmask(SIG_BLOCK, 0, &cur);
	return sigismember(&cur, sig);
}

/* The test host answers getppid() by printing the handler depth the kernel would read from
 * the kernel block. */
static void probe_depth(void)
{
	getppid();
}
