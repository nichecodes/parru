#ifndef PARRU_W64_SYS_SELECT_H
#define PARRU_W64_SYS_SELECT_H
#include <sys/time.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif
#define FD_SETSIZE 64
typedef struct { uint64_t fds_bits; } fd_set;
#define FD_ZERO(s) ((s)->fds_bits = 0)
#define FD_SET(d, s) ((s)->fds_bits |= (1UL << ((d) & 63)))
#define FD_CLR(d, s) ((s)->fds_bits &= ~(1UL << ((d) & 63)))
#define FD_ISSET(d, s) (((s)->fds_bits & (1UL << ((d) & 63))) != 0)
int select(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds, struct timeval *timeout);

#ifdef __cplusplus
}
#endif
#endif
