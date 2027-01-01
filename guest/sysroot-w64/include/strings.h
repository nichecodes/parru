#ifndef PARRU_W64_STRINGS_H
#define PARRU_W64_STRINGS_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
int strcasecmp(const char *s1, const char *s2);
int strncasecmp(const char *s1, const char *s2, size_t n);
int ffs(int i);
#ifdef __cplusplus
}
#endif
#endif
