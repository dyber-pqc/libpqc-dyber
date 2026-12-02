/* libpqc-dyber: MAYO's shake256() is the library's SHAKE256. */
#ifndef MAYO_FIPS202_H
#define MAYO_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

static inline int shake256(unsigned char *output, size_t outputByteLen,
                           const unsigned char *input, size_t inputByteLen) {
    pqc_shake256(output, outputByteLen, input, inputByteLen);
    return (int)outputByteLen;
}

#endif
