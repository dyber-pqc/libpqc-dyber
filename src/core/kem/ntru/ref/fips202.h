/*
 * libpqc-dyber: the one hash the NTRU reference uses (SHA3-256, through
 * crypto_hash_sha3256.h), over the library's Keccak.
 */
#ifndef PQC_NTRU_FIPS202_H
#define PQC_NTRU_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline void sha3_256(unsigned char *output, const unsigned char *input,
                            unsigned long long inlen) {
    pqc_sha3_256(output, input, (size_t)inlen);
}

#endif
