/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef PQC_NTRU_RNG_H
#define PQC_NTRU_RNG_H

#include <stddef.h>
#include <stdint.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen) {
    return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}

#endif
