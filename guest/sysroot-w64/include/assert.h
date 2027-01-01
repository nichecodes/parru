#ifndef PARRU_W64_ASSERT_H
#define PARRU_W64_ASSERT_H

#include <stdlib.h>

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
#define assert(expr) ((expr) ? (void)0 : abort())
#endif

#ifndef __cplusplus
#define static_assert _Static_assert
#endif

#endif
