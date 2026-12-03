/* libpqc-dyber: the reference's randombytes() is the library RNG. */
#ifndef MCELIECE_RANDOMBYTES_H
#define MCELIECE_RANDOMBYTES_H

#include <stddef.h>
#include "pqc/rand.h"

/* 0 on success, -1 if the RNG failed. */
static inline int randombytes(unsigned char *out, size_t outlen)
{
	return pqc_randombytes(out, outlen) == PQC_OK ? 0 : -1;
}

#endif
