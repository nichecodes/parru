#include <math.h>
#include <stdint.h>

/* Thin glue forwarding math.h classification macros to upstream OpenLibm v0.8.8.
 * Zero hand-rolled transcendentals live in guest/sysroot-w64/.
 */
extern int __fpclassifyd(double x);
extern int __fpclassifyf(float x);

int __parru_fpclassifyd(double x) {
    return __fpclassifyd(x);
}

int __parru_fpclassifyf(float x) {
    return __fpclassifyf(x);
}

double nexttoward(double x, long double y) {
    return nextafter(x, (double)y);
}
