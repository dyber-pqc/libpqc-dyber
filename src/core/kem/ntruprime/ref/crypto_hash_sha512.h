/* libpqc-dyber: the reference's SHA-512 is the library's. */
#ifndef PQC_SNTRUP_CRYPTO_HASH_SHA512_H
#define PQC_SNTRUP_CRYPTO_HASH_SHA512_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha2.h"

static inline int crypto_hash_sha512(unsigned char *out, const unsigned char *in,
                                     unsigned long long inlen)
{
    pqc_sha512(out, in, (size_t)inlen);
    return 0;
}

#endif
