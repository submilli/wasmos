// A shared library a program opens with `dlopen` after it has started (`dynamic.c`).
#include <stdio.h>

extern int greet_add(int, int);
extern int greet_shared;

static int opened;

__attribute__((constructor)) static void loaded(void) { opened++; puts("plugin: loaded"); }

int plugin_version = 3;
long plugin_compute(long x) { return greet_add((int)x, greet_shared) * (long)plugin_version + opened; }
const char *plugin_name(void) { return "plugin"; }
