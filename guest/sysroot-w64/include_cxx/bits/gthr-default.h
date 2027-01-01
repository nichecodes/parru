/* Single-threaded cooperative wasm64 gthr-default.h stub (zero pthread.h). */
#ifndef _GLIBCXX_GCC_GTHR_POSIX_H
#define _GLIBCXX_GCC_GTHR_POSIX_H

#define __GTHREADS 0
#define __GTHREADS_CXX0X 0

typedef int __gthread_key_t;
typedef int __gthread_once_t;
typedef int __gthread_mutex_t;
typedef int __gthread_recursive_mutex_t;

#define __GTHREAD_ONCE_INIT 0
#define __GTHREAD_MUTEX_INIT 0
#define __GTHREAD_RECURSIVE_MUTEX_INIT 0

static inline int __gthread_active_p(void) { return 0; }
static inline int __gthread_once(__gthread_once_t *once, void (*func)(void)) {
    if (*once == 0) {
        *once = 1;
        func();
    }
    return 0;
}
static inline int __gthread_mutex_lock(__gthread_mutex_t *) { return 0; }
static inline int __gthread_mutex_trylock(__gthread_mutex_t *) { return 0; }
static inline int __gthread_mutex_unlock(__gthread_mutex_t *) { return 0; }
static inline int __gthread_recursive_mutex_lock(__gthread_recursive_mutex_t *) { return 0; }
static inline int __gthread_recursive_mutex_trylock(__gthread_recursive_mutex_t *) { return 0; }
static inline int __gthread_recursive_mutex_unlock(__gthread_recursive_mutex_t *) { return 0; }

#endif
