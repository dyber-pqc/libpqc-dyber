/*
 * libpqc-dyber: the reference's randombytes() is the library RNG. Unlike
 * the reference it returns nonzero on failure, which key generation and
 * signing pass on (see sign.c and ov.c).
 */
#ifndef _UTILS_RANDOMBYTES_H_
#define _UTILS_RANDOMBYTES_H_

#include <stddef.h>
#include "config.h"
#include "params.h"
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen) {
    return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}

#endif
