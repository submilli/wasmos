/* Leaving a handler with siglongjmp restores the mask and the handler depth. */
#include <setjmp.h>
#include "t.h"

static sigjmp_buf env;
static volatile int jump;

static void handler(int sig)
{
	(void)sig;
	say("handler\n");
	probe_depth();
	if (jump)
		siglongjmp(env, 7);
}

int main(void)
{
	int r;
	signal(SIGUSR1, handler);
	jump = 1;
	r = sigsetjmp(env, 1);
	if (r == 0) {
		raise(SIGUSR1);
		say("not reached\n");
		return 1;
	}
	sayn("jumped with", r);
	probe_depth();
	sayn("USR1 blocked", blocked(SIGUSR1));

	/* The handler still works, and returning from it normally still works. */
	jump = 0;
	raise(SIGUSR1);
	probe_depth();
	return 0;
}
