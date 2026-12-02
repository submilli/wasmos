/* A function pointer at or above DYN_BASE (0x1000000) is the address of RV64 machine code.
 * The gate that postlink puts on every indirect call sends such a call to the kernel, which
 * interprets the code there. Nothing is mapped at this address, so the first fetch is a
 * segmentation fault. A pointer below DYN_BASE goes through the function table as always. */
#include <string.h>
#include <unistd.h>

typedef long (*fn)(long);

static void say(const char *s)
{
	write(1, s, strlen(s));
}

static long twice(long x)
{
	return 2 * x;
}

int main(void)
{
	volatile fn table_target = twice;
	volatile fn dynamic_target = (fn)0x1000040;

	if (table_target(21) == 42)
		say("table target called\n");
	say("calling dynamic code\n");
	dynamic_target(1);
	say("not reached\n");
	return 0;
}
