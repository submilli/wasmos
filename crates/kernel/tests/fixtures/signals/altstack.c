/* SA_ONSTACK runs the handler on the alternate stack, and the kernel knows it is there. */
#include "t.h"

static char alt[16384];

static int on_alt(void *p)
{
	return (char *)p >= alt && (char *)p < alt + sizeof alt;
}

static void on_stack(int sig)
{
	char here;
	stack_t cur, try;
	(void)sig;
	sayn("onstack handler on alt", on_alt(&here));
	sigaltstack(0, &cur);
	sayn("kernel says on stack", (cur.ss_flags & SS_ONSTACK) != 0);
	try.ss_sp = alt;
	try.ss_size = sizeof alt;
	try.ss_flags = 0;
	sayn("changing it fails", sigaltstack(&try, 0) == -1 && errno == EPERM);
	/* A handler without SA_ONSTACK that interrupts this one stays on this stack. */
	raise(SIGUSR2);
}

static void plain(int sig)
{
	char here;
	(void)sig;
	sayn("plain handler on alt", on_alt(&here));
}

int main(void)
{
	struct sigaction sa;
	stack_t ss, cur;
	ss.ss_sp = alt;
	ss.ss_size = sizeof alt;
	ss.ss_flags = 0;
	sayn("sigaltstack", sigaltstack(&ss, 0));

	memset(&sa, 0, sizeof sa);
	sa.sa_handler = plain;
	sigaction(SIGUSR2, &sa, 0);
	raise(SIGUSR2);

	sa.sa_handler = on_stack;
	sa.sa_flags = SA_ONSTACK;
	sigaction(SIGUSR1, &sa, 0);
	raise(SIGUSR1);

	sigaltstack(0, &cur);
	sayn("after: on stack", (cur.ss_flags & SS_ONSTACK) != 0);
	return 0;
}
