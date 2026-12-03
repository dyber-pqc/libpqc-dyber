/*
 * libpqc-dyber: the reference's randombytes() is the library RNG.
 *
 * The reference cannot report an RNG failure (randombytes() returns
 * nothing, and key generation draws a varying amount of randomness), so
 * a failure is recorded in a thread-local flag that the glue
 * (../sntrup_level.inc) clears before and checks after each call.
 */
#ifndef PQC_SNTRUP_RANDOMBYTES_H
#define PQC_SNTRUP_RANDOMBYTES_H

#include <stddef.h>
#include <string.h>
#include "pqc/rand.h"

#if defined(_MSC_VER)
#define SNTRUP_THREAD_LOCAL __declspec(thread)
#else
#define SNTRUP_THREAD_LOCAL _Thread_local
#endif

static SNTRUP_THREAD_LOCAL int sntrup_rng_failed;

static inline void randombytes(unsigned char *x, unsigned long long xlen)
{
    if (pqc_randombytes(x, (size_t)xlen) != PQC_OK) {
        memset(x, 0, (size_t)xlen);
        sntrup_rng_failed = 1;
    }
}

#endif
