#ifndef PARRU_W64_POLL_H
#define PARRU_W64_POLL_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
typedef uint64_t nfds_t;
#define POLLIN 0x001
#define POLLPRI 0x002
#define POLLOUT 0x004
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLNVAL 0x020
struct pollfd { int fd; short events; short revents; };
int poll(struct pollfd *fds, nfds_t nfds, int timeout);

#ifdef __cplusplus
}
#endif
#endif
