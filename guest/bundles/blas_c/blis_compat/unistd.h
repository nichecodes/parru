#ifndef PARRU_BLIS_COMPAT_UNISTD_H
#define PARRU_BLIS_COMPAT_UNISTD_H

#include <stddef.h>

/* Freestanding non-POSIX stub header required only by BLIS 2.1 bli_winsys.c include. */
typedef long ssize_t;
unsigned int sleep(unsigned int seconds);

#endif
