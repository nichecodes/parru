#ifndef PARRU_CBLAS_H
#define PARRU_CBLAS_H

#ifdef __cplusplus
extern "C" {
#endif

#include "semicolon_cblas.h"

#ifndef CBLAS_INT
#define CBLAS_INT INT
#endif

#ifndef CBLAS_FUNC
#define CBLAS_FUNC(name) name
#endif

#ifdef __cplusplus
}
#endif

#endif /* PARRU_CBLAS_H */
