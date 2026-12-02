/* libpqc-dyber: MAYO's randombytes() is the library RNG. */
#ifndef MAYO_RANDOMBYTES_H
#define MAYO_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, size_t xlen) {
    return pqc_randombytes(x, xlen) == PQC_OK ? 0 : -1;
}

#endif
