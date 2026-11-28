/* A handler runs before raise() returns. */
#include "t.h"

static volatile int got;

static void handler(int sig)
{
	got = sig;
	say("handler\n");
}

int main(void)
{
	signal(SIGUSR1, handler);
	say("before\n");
	raise(SIGUSR1);
	sayn("got", got);
	return 0;
}
