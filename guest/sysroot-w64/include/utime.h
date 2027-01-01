#ifndef PARRU_W64_UTIME_H
#define PARRU_W64_UTIME_H
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif
struct utimbuf { time_t actime; time_t modtime; };
int utime(const char *filename, const struct utimbuf *times);

#ifdef __cplusplus
}
#endif
#endif
