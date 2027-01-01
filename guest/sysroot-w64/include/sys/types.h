#ifndef PARRU_W64_SYS_TYPES_H
#define PARRU_W64_SYS_TYPES_H

#include <stddef.h>
#include <stdint.h>

typedef int64_t off_t;
typedef int64_t ssize_t;
typedef int32_t pid_t;
typedef uint32_t uid_t;
typedef uint32_t gid_t;
typedef uint32_t mode_t;
typedef uint64_t dev_t;
typedef uint64_t ino_t;
typedef uint64_t nlink_t;
typedef int64_t blksize_t;
typedef int64_t blkcnt_t;
typedef int64_t suseconds_t;
typedef uint64_t useconds_t;
typedef uint32_t id_t;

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
#ifndef PARRU_STRUCT_TIMESPEC_DEFINED
#define PARRU_STRUCT_TIMESPEC_DEFINED 1
struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
#endif

#endif
