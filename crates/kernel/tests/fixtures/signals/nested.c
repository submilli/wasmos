/* A handler can be interrupted by another signal's handler; the depth counter follows. */
#include "t.h"

static void second(int sig)
{
	(void)sig;
	say("second\n");
	probe_depth();
}

static void first(int sig)
{
	(void)sig;
	say("first in\n");
	probe_depth();
	raise(SIGUSR2);
	say("first out\n");
	probe_depth();
}

int main(void)
{
	signal(SIGUSR1, first);
	signal(SIGUSR2, second);
	probe_depth();
	raise(SIGUSR1);
	probe_depth();
	return 0;
}
