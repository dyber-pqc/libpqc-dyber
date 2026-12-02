/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Stateful signing context for LMS and XMSS: reserve, persist, then sign.
 * See include/pqc/sig.h and docs/stateful-signatures.md.
 *
 * The context keeps two indices:
 *
 *   next      the index the next signature will use; the in-memory copy
 *             of the secret key always holds it;
 *   reserved  the index held by the last secret key the persist callback
 *             stored and acknowledged.
 *
 * Invariant: next <= reserved <= max.  A signature is only ever made with
 * an index i < reserved, so the stored key is ahead of every signature
 * released.  reserved only grows: every key handed to the callback has a
 * larger index than any handed to it before, so even a failed or torn
 * write cannot move the stored index back behind a released signature
 * (provided the callback replaces the stored key atomically).
 */

#include <string.h>
#include <stdlib.h>

#include "pqc/sig.h"
#include "pqc/common.h"
#include "core/sig/sig_internal.h"

struct pqc_sig_stateful_s {
    PQC_SIG *sig;
    const pqc_sig_vtable_t *vt;
    size_t sk_len;
    uint8_t *sk;          /* working key; its index is always `next`   */
    uint8_t *sk_persist;  /* scratch for the key handed to the callback */
    uint64_t next;
    uint64_t reserved;
    uint64_t max;
    uint64_t batch;
    pqc_sig_persist_fn persist;
    void *user_data;
};

static int stateful_vtable_ok(const pqc_sig_vtable_t *vt)
{
    return vt->is_stateful && vt->sign_stateful &&
           vt->sk_get_index && vt->sk_set_index;
}

pqc_status_t pqc_sig_signatures_remaining(const PQC_SIG *sig,
                                          const uint8_t *secret_key,
                                          uint64_t *remaining)
{
    uint64_t index, max;
    pqc_status_t rc;

    if (!sig || !secret_key || !remaining)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!stateful_vtable_ok(sig->vtable))
        return PQC_ERROR_NOT_SUPPORTED;
    rc = sig->vtable->sk_get_index(secret_key, &index, &max);
    if (rc != PQC_OK)
        return rc;
    *remaining = max - index;
    return PQC_OK;
}

pqc_status_t pqc_sig_stateful_new(PQC_SIG_STATEFUL **ctx,
                                  const char *algorithm,
                                  const uint8_t *secret_key,
                                  size_t secret_key_len,
                                  pqc_sig_persist_fn persist,
                                  void *user_data,
                                  uint64_t reserve_batch)
{
    PQC_SIG_STATEFUL *c;
    PQC_SIG *sig;
    uint64_t index, max;
    pqc_status_t rc;

    if (ctx)
        *ctx = NULL;
    if (!ctx || !algorithm || !secret_key || !persist || reserve_batch == 0)
        return PQC_ERROR_INVALID_ARGUMENT;

    sig = pqc_sig_new(algorithm);
    if (!sig)
        return PQC_ERROR_NOT_SUPPORTED;
    if (!stateful_vtable_ok(sig->vtable)) {
        pqc_sig_free(sig);
        return PQC_ERROR_NOT_SUPPORTED;
    }
    if (secret_key_len != sig->vtable->secret_key_size) {
        pqc_sig_free(sig);
        return PQC_ERROR_INVALID_ARGUMENT;
    }
    rc = sig->vtable->sk_get_index(secret_key, &index, &max);
    if (rc != PQC_OK) {
        pqc_sig_free(sig);
        return rc;
    }

    c = (PQC_SIG_STATEFUL *)calloc(1, sizeof(*c));
    if (!c) {
        pqc_sig_free(sig);
        return PQC_ERROR_ALLOC;
    }
    c->sig = sig;
    c->vt = sig->vtable;
    c->sk_len = secret_key_len;
    c->sk = (uint8_t *)pqc_malloc(secret_key_len);
    c->sk_persist = (uint8_t *)pqc_malloc(secret_key_len);
    if (!c->sk || !c->sk_persist) {
        pqc_sig_stateful_free(c);
        return PQC_ERROR_ALLOC;
    }
    memcpy(c->sk, secret_key, secret_key_len);
    /*
     * The stored key's index is where the next process may start, so
     * nothing at or beyond it has been released, and nothing below it can
     * be used again: start with an empty reservation at that index.
     */
    c->next = index;
    c->reserved = index;
    c->max = max;
    c->batch = reserve_batch;
    c->persist = persist;
    c->user_data = user_data;

    *ctx = c;
    return PQC_OK;
}

void pqc_sig_stateful_free(PQC_SIG_STATEFUL *ctx)
{
    if (!ctx)
        return;
    pqc_free(ctx->sk, ctx->sk_len);
    pqc_free(ctx->sk_persist, ctx->sk_len);
    pqc_sig_free(ctx->sig);
    pqc_memzero(ctx, sizeof(*ctx));
    free(ctx);
}

/*
 * Store a key whose index is new_reserved (> ctx->reserved), and only if
 * the callback succeeds, extend the reservation to it.
 */
static pqc_status_t stateful_persist(PQC_SIG_STATEFUL *ctx,
                                     uint64_t new_reserved)
{
    pqc_status_t rc;
    int cb;

    if (new_reserved <= ctx->reserved || new_reserved > ctx->max)
        return PQC_ERROR_INTERNAL;

    memcpy(ctx->sk_persist, ctx->sk, ctx->sk_len);
    rc = ctx->vt->sk_set_index(ctx->sk_persist, new_reserved);
    if (rc != PQC_OK) {
        pqc_memzero(ctx->sk_persist, ctx->sk_len);
        return PQC_ERROR_INTERNAL;
    }
    cb = ctx->persist(ctx->user_data, ctx->sk_persist, ctx->sk_len);
    pqc_memzero(ctx->sk_persist, ctx->sk_len);
    if (cb != 0)
        return PQC_ERROR_STATE_PERSIST_FAILED;

    ctx->reserved = new_reserved;
    return PQC_OK;
}

pqc_status_t pqc_sig_stateful_reserve(PQC_SIG_STATEFUL *ctx, uint64_t count)
{
    if (!ctx || count == 0)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (count > ctx->max - ctx->next)
        return PQC_ERROR_STATE_EXHAUSTED;
    if (ctx->reserved - ctx->next >= count)
        return PQC_OK;
    return stateful_persist(ctx, ctx->next + count);
}

pqc_status_t pqc_sig_stateful_sign(PQC_SIG_STATEFUL *ctx,
                                   uint8_t *signature,
                                   size_t *signature_len,
                                   const uint8_t *message,
                                   size_t message_len)
{
    uint64_t index, max;
    pqc_status_t rc;

    if (!ctx || !signature || !signature_len || !message)
        return PQC_ERROR_INVALID_ARGUMENT;
    *signature_len = 0;

    if (ctx->next >= ctx->max)
        return PQC_ERROR_STATE_EXHAUSTED;

    if (ctx->next == ctx->reserved) {
        uint64_t n = ctx->max - ctx->next;
        if (n > ctx->batch)
            n = ctx->batch;
        rc = stateful_persist(ctx, ctx->next + n);
        if (rc != PQC_OK)
            return rc;
    }

    /* Defensive: the working key must hold exactly `next`. */
    rc = ctx->vt->sk_get_index(ctx->sk, &index, &max);
    if (rc != PQC_OK || index != ctx->next || ctx->next >= ctx->reserved)
        return PQC_ERROR_INTERNAL;

    rc = ctx->vt->sign_stateful(signature, signature_len, message,
                                message_len, ctx->sk);

    /*
     * Whatever happened, index `next` is spent. A failure can come after
     * part of a one-time signature was computed with it (LMS computes the
     * LM-OTS signature before the authentication path, which allocates),
     * so it must never be used for another message. It lies inside the
     * stored reservation, so skipping it is always safe.
     */
    ctx->next++;
    if (ctx->vt->sk_set_index(ctx->sk, ctx->next) != PQC_OK && rc == PQC_OK)
        rc = PQC_ERROR_INTERNAL;

    if (rc != PQC_OK) {
        pqc_memzero(signature, ctx->vt->max_signature_size);
        *signature_len = 0;
    }
    return rc;
}

uint64_t pqc_sig_stateful_remaining(const PQC_SIG_STATEFUL *ctx)
{
    return ctx ? ctx->max - ctx->next : 0;
}

uint64_t pqc_sig_stateful_reserved(const PQC_SIG_STATEFUL *ctx)
{
    return ctx ? ctx->reserved - ctx->next : 0;
}

const PQC_SIG *pqc_sig_stateful_sig(const PQC_SIG_STATEFUL *ctx)
{
    return ctx ? ctx->sig : NULL;
}
