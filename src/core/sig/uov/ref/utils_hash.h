/*
 * libpqc-dyber: the reference's hash adapter (utils/utils_hash.h) over the
 * library's incremental SHAKE256, which is what the reference selects by
 * default (it does not define _HASH_SHAKE128_).
 */
#ifndef _UTILS_HASH2_H_
#define _UTILS_HASH2_H_

#include <stddef.h>
#include <string.h>
#include "config.h"
#include "params.h"
#include "pqc/common.h"
#include "core/common/hash/sha3.h"

typedef pqc_shake256_ctx hash_ctx;

static inline int hash_init(hash_ctx *ctx) {
    pqc_shake256_init(ctx);
    return 0;
}

static inline int hash_update(hash_ctx *ctx, const unsigned char *mesg, size_t mlen) {
    if (mlen) {
        pqc_shake256_absorb(ctx, mesg, mlen);
    }
    return 0;
}

static inline int hash_ctx_copy(hash_ctx *nctx, const hash_ctx *octx) {
    memcpy(nctx, octx, sizeof *nctx);
    return 0;
}

/* Squeezes dlen bytes and wipes the context (the reference frees it). */
static inline int hash_final_digest(unsigned char *digest, size_t dlen, hash_ctx *ctx) {
    pqc_shake256_finalize(ctx);
    if (dlen) {
        pqc_shake256_squeeze(ctx, digest, dlen);
    }
    pqc_memzero(ctx, sizeof *ctx);
    return 0;
}

#endif
