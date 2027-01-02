// A shared library a program opens with `dlopen` after it has started (`dynamic.c`).
#include <stdio.h>

extern int greet_add(int, int);
extern int greet_shared;
extern long greet_crash_fault(long);
extern long greet_crash_brk(long);

static int opened;

__attribute__((constructor)) static void loaded(void) { opened++; puts("plugin: loaded"); }

int plugin_version = 3;
long plugin_compute(long x) { return greet_add((int)x, greet_shared) * (long)plugin_version + opened; }
const char *plugin_name(void) { return "plugin"; }
__attribute__((noinline)) long plugin_crash_fault(long depth) { return greet_crash_fault(depth) + 1; }
__attribute__((noinline)) long plugin_crash_brk(long x) { return greet_crash_brk(x) + 1; }
