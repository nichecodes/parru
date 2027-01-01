#ifndef PARRU_W64_SETJMP_H
#define PARRU_W64_SETJMP_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
typedef uint64_t jmp_buf[8];
int setjmp(jmp_buf env);
__attribute__((noreturn)) void longjmp(jmp_buf env, int val);

#ifdef __cplusplus
}
#endif
#endif
