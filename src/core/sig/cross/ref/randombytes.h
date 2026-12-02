/*
 * libpqc-dyber: the reference's randombytes() is the library RNG, and
 * returns nonzero on failure (the reference's returned nothing).
 */
#pragma once

#include <stddef.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *x, unsigned long long xlen)
{
   return pqc_randombytes(x, (size_t)xlen) == PQC_OK ? 0 : -1;
}
