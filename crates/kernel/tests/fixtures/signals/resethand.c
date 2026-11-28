/* SA_NODEFER leaves the signal unblocked in its handler; SA_RESETHAND makes the handler
 * one-shot, so the second signal takes the default action and ends the process. */
#include "t.h"

static void handler(int sig)
{
	(void)sig;
	sayn("in handler: USR1 blocked", blocked(SIGUSR1));
}

int main(void)
{
	struct sigaction sa, cur;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = handler;
	sa.sa_flags = SA_RESETHAND | SA_NODEFER;
	sigaction(SIGUSR1, &sa, 0);
	raise(SIGUSR1);
	sigaction(SIGUSR1, 0, &cur);
	sayn("handler reset to default", cur.sa_handler == SIG_DFL);
	raise(SIGUSR1);
	say("not reached\n");
	return 0;
}
