#ifndef PARRU_W64_FENV_H
#define PARRU_W64_FENV_H

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned int fexcept_t;
typedef struct { unsigned int cw; } fenv_t;
#define FE_TONEAREST 0
#define FE_DOWNWARD 1
#define FE_UPWARD 2
#define FE_TOWARDZERO 3
#define FE_INVALID 1
#define FE_DIVBYZERO 4
#define FE_OVERFLOW 8
#define FE_UNDERFLOW 16
#define FE_INEXACT 32
#define FE_ALL_EXCEPT (FE_INVALID|FE_DIVBYZERO|FE_OVERFLOW|FE_UNDERFLOW|FE_INEXACT)
#define FE_DFL_ENV ((const fenv_t *)0)
static inline int fegetround(void) { return FE_TONEAREST; }
static inline int fesetround(int r) { return r == FE_TONEAREST ? 0 : -1; }
static inline int feclearexcept(int e) { (void)e; return 0; }
static inline int fetestexcept(int e) { (void)e; return 0; }
static inline int feraiseexcept(int e) { (void)e; return 0; }
static inline int fegetexceptflag(fexcept_t *p, int e) { (void)e; if (p) *p = 0; return 0; }
static inline int fesetexceptflag(const fexcept_t *p, int e) { (void)p; (void)e; return 0; }
static inline int fegetenv(fenv_t *p) { if (p) p->cw = 0; return 0; }
static inline int fesetenv(const fenv_t *p) { (void)p; return 0; }
static inline int feholdexcept(fenv_t *p) { if (p) p->cw = 0; return 0; }
static inline int feupdateenv(const fenv_t *p) { (void)p; return 0; }

#ifdef __cplusplus
}
#endif

#endif
