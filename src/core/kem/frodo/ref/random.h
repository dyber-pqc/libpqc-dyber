/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef FRODO_RANDOM_H
#define FRODO_RANDOM_H

#include <stddef.h>
#include "pqc/rand.h"

static inline int randombytes(unsigned char *random_array, unsigned long long nbytes) {
    return pqc_randombytes(random_array, (size_t)nbytes) == PQC_OK ? 0 : 1;
}

#endif
