/*
 * libpqc-dyber: replaces the reference's shake/ directory (XKCP). The
 * reference calls the XKCP Keccak_Hash* interface for SHAKE256 only, with
 * lengths in bits that are always whole bytes; this maps it onto the
 * library's incremental SHAKE256. SHAKE128 (PK_EXPAND_SHAKE) is not built.
 */
#ifndef SNOVA_SHAKE_H
#define SNOVA_SHAKE_H

#include <stddef.h>
#include <stdint.h>

#include "core/common/hash/sha3.h"

typedef struct {
    pqc_shake256_ctx ctx;
} Keccak_HashInstance;

static inline void snova_keccak_init_shake256(Keccak_HashInstance *h)
{
    pqc_shake256_init(&h->ctx);
}
#define Keccak_HashInitialize_SHAKE256(h) snova_keccak_init_shake256(h)

static inline void Keccak_HashUpdate(Keccak_HashInstance *h,
                                     const uint8_t *data, size_t databitlen)
{
    pqc_shake256_absorb(&h->ctx, data, databitlen / 8);
}

static inline void Keccak_HashFinal(Keccak_HashInstance *h, uint8_t *unused)
{
    (void)unused;
    pqc_shake256_finalize(&h->ctx);
}

static inline void Keccak_HashSqueeze(Keccak_HashInstance *h, uint8_t *out,
                                      size_t outbitlen)
{
    pqc_shake256_squeeze(&h->ctx, out, outbitlen / 8);
}

#endif
