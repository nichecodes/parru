#ifndef PARRU_W64_ALLOCA_H
#define PARRU_W64_ALLOCA_H
#include <stddef.h>
#define alloca(size) __builtin_alloca(size)
#endif
