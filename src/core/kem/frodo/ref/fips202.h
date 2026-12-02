/* libpqc-dyber: the reference's SHAKE functions are the library's. */
#ifndef FRODO_FIPS202_H
#define FRODO_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline void shake128(unsigned char *output, unsigned long long outlen,
                            const unsigned char *input, unsigned long long inlen) {
    pqc_shake128(output, (size_t)outlen, input, (size_t)inlen);
}

static inline void shake256(unsigned char *output, unsigned long long outlen,
                            const unsigned char *input, unsigned long long inlen) {
    pqc_shake256(output, (size_t)outlen, input, (size_t)inlen);
}

#endif
