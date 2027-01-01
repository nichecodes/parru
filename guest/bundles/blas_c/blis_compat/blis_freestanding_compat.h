#ifndef PARRU_BLIS_FREESTANDING_COMPAT_H
#define PARRU_BLIS_FREESTANDING_COMPAT_H

#include <stddef.h>

#ifndef RAND_MAX
#define RAND_MAX 2147483647
#endif

int rand(void);
void srand(unsigned int seed);

float sqrtf(float x);
float fabsf(float x);
double hypot(double x, double y);
float hypotf(float x, float y);
double copysign(double x, double y);
float copysignf(float x, float y);
float sinf(float x);
float cosf(float x);
float atan2f(float y, float x);

int isinf(double x);
int isnan(double x);
int isinff(float x);
int isnanf(float x);

char *getenv(const char *name);
void exit(int status);
void abort(void);

#endif
