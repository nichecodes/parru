#ifndef PARRU_SCI_INITTAB_H
#define PARRU_SCI_INITTAB_H

#include "Python.h"

typedef struct {
    const char *name;
    PyObject *(*initfunc)(void);
} ParruSciExtEntry;

/* Null-terminated table generated at build time for the scientific wasm64 guest. */
extern const ParruSciExtEntry kParruSciExtensions[];

#endif /* PARRU_SCI_INITTAB_H */
