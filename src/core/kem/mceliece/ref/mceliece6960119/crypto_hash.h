/* libpqc-dyber: SHAKE256 from the library's Keccak. */
#ifndef MCELIECE_CRYPTO_HASH_H
#define MCELIECE_CRYPTO_HASH_H

#include "core/common/hash/sha3.h"

#define crypto_hash_32b(out,in,inlen) \
  pqc_shake256(out,32,in,inlen)

#define shake(out,outlen,in,inlen) \
  pqc_shake256(out,outlen,in,inlen)

#endif
