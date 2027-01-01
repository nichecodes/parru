#ifndef PARRU_W64_TIME_H
#define PARRU_W64_TIME_H

#include <stddef.h>
#include <stdint.h>

#ifndef PARRU_TIME_T_DEFINED
#define PARRU_TIME_T_DEFINED 1
typedef int64_t time_t;
#endif
#ifndef PARRU_CLOCK_T_DEFINED
#define PARRU_CLOCK_T_DEFINED 1
typedef int64_t clock_t;
#endif
#ifndef PARRU_CLOCKID_T_DEFINED
#define PARRU_CLOCKID_T_DEFINED 1
typedef int32_t clockid_t;
#endif

#define CLOCKS_PER_SEC 1000000L
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_PROCESS_CPUTIME_ID 2
#define CLOCK_THREAD_CPUTIME_ID 3

#ifndef PARRU_STRUCT_TIMESPEC_DEFINED
#define PARRU_STRUCT_TIMESPEC_DEFINED 1
struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
#endif

struct tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
    long tm_gmtoff;
    const char *tm_zone;
};

#ifdef __cplusplus
extern "C" {
#endif

extern char *tzname[2];
extern long timezone;
extern int daylight;

time_t time(time_t *tloc);
clock_t clock(void);
double difftime(time_t time1, time_t time0);
time_t mktime(struct tm *tm);
time_t timegm(struct tm *tm);
struct tm *gmtime(const time_t *timep);
struct tm *gmtime_r(const time_t *timep, struct tm *result);
struct tm *localtime(const time_t *timep);
struct tm *localtime_r(const time_t *timep, struct tm *result);
char *asctime(const struct tm *tm);
char *ctime(const time_t *timep);
size_t strftime(char *s, size_t max, const char *format, const struct tm *tm);
int clock_gettime(clockid_t clk_id, struct timespec *tp);
int clock_getres(clockid_t clk_id, struct timespec *res);
int nanosleep(const struct timespec *req, struct timespec *rem);
void tzset(void);

#ifdef __cplusplus
}
#endif

#endif
