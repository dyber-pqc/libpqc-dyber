/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Pre-hash signing (HashML-DSA, FIPS 204 section 5.4; HashSLH-DSA,
 * FIPS 205 section 10.2) and ML-DSA external mu, dispatched to the
 * schemes that support them (ML-DSA-*, SLH-DSA-*).
 *
 * The pre-hash functions are the twelve FIPS 204 and FIPS 205 list, each
 * identified in M' by the DER encoding of its OID under
 * 2.16.840.1.101.3.4.2 (NIST hash algorithms):
 *
 *   06 09 60 86 48 01 65 03 04 02 <arc>
 */

#include <string.h>

#include "pqc/common.h"
#include "pqc/sig.h"
#include "core/sig/sig_internal.h"
#include "core/common/hash/sha2.h"
#include "core/common/hash/sha3.h"

#define PREHASH_OID_BYTES 11
#define PREHASH_MAX_DIGEST 64
#define SIG_MAX_CTX_BYTES 255

typedef struct {
    pqc_prehash_t id;
    uint8_t arc;            /* last OID arc */
    size_t digest_len;
} prehash_info_t;

static const prehash_info_t prehash_table[] = {
    { PQC_PREHASH_SHA2_256,     1, 32 },
    { PQC_PREHASH_SHA2_384,     2, 48 },
    { PQC_PREHASH_SHA2_512,     3, 64 },
    { PQC_PREHASH_SHA2_224,     4, 28 },
    { PQC_PREHASH_SHA2_512_224, 5, 28 },
    { PQC_PREHASH_SHA2_512_256, 6, 32 },
    { PQC_PREHASH_SHA3_224,     7, 28 },
    { PQC_PREHASH_SHA3_256,     8, 32 },
    { PQC_PREHASH_SHA3_384,     9, 48 },
    { PQC_PREHASH_SHA3_512,    10, 64 },
    { PQC_PREHASH_SHAKE128,    11, 32 },   /* 256-bit output */
    { PQC_PREHASH_SHAKE256,    12, 64 },   /* 512-bit output */
};

static const prehash_info_t *prehash_find(pqc_prehash_t id)
{
    size_t i;
    for (i = 0; i < sizeof prehash_table / sizeof prehash_table[0]; i++)
        if (prehash_table[i].id == id)
            return &prehash_table[i];
    return NULL;
}

size_t pqc_prehash_digest_size(pqc_prehash_t hash)
{
    const prehash_info_t *h = prehash_find(hash);
    return h ? h->digest_len : 0;
}

static void prehash_compute(pqc_prehash_t id, uint8_t *out,
                            const uint8_t *msg, size_t len)
{
    switch (id) {
    case PQC_PREHASH_SHA2_224:     pqc_sha224(out, msg, len); break;
    case PQC_PREHASH_SHA2_256:     pqc_sha256(out, msg, len); break;
    case PQC_PREHASH_SHA2_384:     pqc_sha384(out, msg, len); break;
    case PQC_PREHASH_SHA2_512:     pqc_sha512(out, msg, len); break;
    case PQC_PREHASH_SHA2_512_224: pqc_sha512_224(out, msg, len); break;
    case PQC_PREHASH_SHA2_512_256: pqc_sha512_256(out, msg, len); break;
    case PQC_PREHASH_SHA3_224:     pqc_sha3_224(out, msg, len); break;
    case PQC_PREHASH_SHA3_256:     pqc_sha3_256(out, msg, len); break;
    case PQC_PREHASH_SHA3_384:     pqc_sha3_384(out, msg, len); break;
    case PQC_PREHASH_SHA3_512:     pqc_sha3_512(out, msg, len); break;
    case PQC_PREHASH_SHAKE128:     pqc_shake128(out, 32, msg, len); break;
    case PQC_PREHASH_SHAKE256:     pqc_shake256(out, 64, msg, len); break;
    }
}

/* oid_ph = DER(OID) || digest. Returns its length. */
static size_t prehash_encode(uint8_t out[PREHASH_OID_BYTES + PREHASH_MAX_DIGEST],
                             const prehash_info_t *h, const uint8_t *digest)
{
    static const uint8_t prefix[PREHASH_OID_BYTES - 1] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02
    };
    memcpy(out, prefix, sizeof prefix);
    out[PREHASH_OID_BYTES - 1] = h->arc;
    memcpy(out + PREHASH_OID_BYTES, digest, h->digest_len);
    return PREHASH_OID_BYTES + h->digest_len;
}

pqc_status_t pqc_sig_sign_digest(const PQC_SIG *sig,
                                  uint8_t *signature, size_t *signature_len,
                                  const uint8_t *digest, size_t digest_len,
                                  const uint8_t *context, size_t context_len,
                                  pqc_prehash_t hash,
                                  const uint8_t *secret_key)
{
    uint8_t oid_ph[PREHASH_OID_BYTES + PREHASH_MAX_DIGEST];
    const prehash_info_t *h;
    size_t n;
    pqc_status_t rc;

    if (!sig || !signature || !signature_len || !digest || !secret_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len > SIG_MAX_CTX_BYTES || (context_len && !context))
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->sign_prehash)
        return PQC_ERROR_NOT_SUPPORTED;
    h = prehash_find(hash);
    if (!h)
        return PQC_ERROR_NOT_SUPPORTED;
    if (digest_len != h->digest_len)
        return PQC_ERROR_INVALID_ARGUMENT;
    n = prehash_encode(oid_ph, h, digest);
    rc = sig->vtable->sign_prehash(signature, signature_len, oid_ph, n,
                                   context, context_len, secret_key);
    SIG_STACK_WIPE(sig->vtable);
    if (rc != PQC_OK)
        SIG_WIPE_FAILED_SIGNATURE(sig->vtable, signature, signature_len);
    return rc;
}

pqc_status_t pqc_sig_verify_digest(const PQC_SIG *sig,
                                    const uint8_t *digest, size_t digest_len,
                                    const uint8_t *context, size_t context_len,
                                    pqc_prehash_t hash,
                                    const uint8_t *signature,
                                    size_t signature_len,
                                    const uint8_t *public_key)
{
    uint8_t oid_ph[PREHASH_OID_BYTES + PREHASH_MAX_DIGEST];
    const prehash_info_t *h;
    size_t n;

    if (!sig || !digest || !signature || !public_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len && !context)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->verify_prehash)
        return PQC_ERROR_NOT_SUPPORTED;
    h = prehash_find(hash);
    if (!h)
        return PQC_ERROR_NOT_SUPPORTED;
    /* As for pqc_sig_verify_ctx: a context longer than 255 bytes is a
     * signature that does not verify (FIPS 204 Algorithm 5, FIPS 205
     * Algorithm 25), as is a digest of the wrong length. */
    if (context_len > SIG_MAX_CTX_BYTES || digest_len != h->digest_len)
        return PQC_ERROR_VERIFICATION_FAILED;
    if (signature_len == 0 || signature_len > sig->vtable->max_signature_size)
        return PQC_ERROR_VERIFICATION_FAILED;
    n = prehash_encode(oid_ph, h, digest);
    return sig->vtable->verify_prehash(oid_ph, n, context, context_len,
                                       signature, signature_len, public_key);
}

pqc_status_t pqc_sig_sign_prehash(const PQC_SIG *sig,
                                   uint8_t *signature, size_t *signature_len,
                                   const uint8_t *message, size_t message_len,
                                   const uint8_t *context, size_t context_len,
                                   pqc_prehash_t hash,
                                   const uint8_t *secret_key)
{
    uint8_t ph[PREHASH_MAX_DIGEST];
    const prehash_info_t *h;

    if (!sig || !message)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->sign_prehash)
        return PQC_ERROR_NOT_SUPPORTED;
    h = prehash_find(hash);
    if (!h)
        return PQC_ERROR_NOT_SUPPORTED;
    prehash_compute(hash, ph, message, message_len);
    return pqc_sig_sign_digest(sig, signature, signature_len, ph,
                               h->digest_len, context, context_len, hash,
                               secret_key);
}

pqc_status_t pqc_sig_verify_prehash(const PQC_SIG *sig,
                                     const uint8_t *message, size_t message_len,
                                     const uint8_t *context, size_t context_len,
                                     pqc_prehash_t hash,
                                     const uint8_t *signature,
                                     size_t signature_len,
                                     const uint8_t *public_key)
{
    uint8_t ph[PREHASH_MAX_DIGEST];
    const prehash_info_t *h;

    if (!sig || !message)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->verify_prehash)
        return PQC_ERROR_NOT_SUPPORTED;
    h = prehash_find(hash);
    if (!h)
        return PQC_ERROR_NOT_SUPPORTED;
    prehash_compute(hash, ph, message, message_len);
    return pqc_sig_verify_digest(sig, ph, h->digest_len, context,
                                 context_len, hash, signature,
                                 signature_len, public_key);
}

/* ------------------------------------------------------------------ */
/* ML-DSA external mu                                                   */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_sig_compute_mu(const PQC_SIG *sig, uint8_t *mu,
                                 const uint8_t *message, size_t message_len,
                                 const uint8_t *context, size_t context_len,
                                 const uint8_t *public_key)
{
    if (!sig || !mu || !message || !public_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len > SIG_MAX_CTX_BYTES || (context_len && !context))
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->compute_mu)
        return PQC_ERROR_NOT_SUPPORTED;
    return sig->vtable->compute_mu(mu, message, message_len,
                                   context, context_len, public_key);
}

pqc_status_t pqc_sig_sign_mu(const PQC_SIG *sig,
                              uint8_t *signature, size_t *signature_len,
                              const uint8_t *mu, size_t mu_len,
                              const uint8_t *secret_key)
{
    pqc_status_t rc;

    if (!sig || !signature || !signature_len || !mu || !secret_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->sign_mu)
        return PQC_ERROR_NOT_SUPPORTED;
    if (mu_len != PQC_SIG_MU_BYTES)
        return PQC_ERROR_INVALID_ARGUMENT;
    rc = sig->vtable->sign_mu(signature, signature_len, mu, secret_key);
    SIG_STACK_WIPE(sig->vtable);
    if (rc != PQC_OK)
        SIG_WIPE_FAILED_SIGNATURE(sig->vtable, signature, signature_len);
    return rc;
}

pqc_status_t pqc_sig_verify_mu(const PQC_SIG *sig,
                                const uint8_t *mu, size_t mu_len,
                                const uint8_t *signature, size_t signature_len,
                                const uint8_t *public_key)
{
    if (!sig || !mu || !signature || !public_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->verify_mu)
        return PQC_ERROR_NOT_SUPPORTED;
    if (mu_len != PQC_SIG_MU_BYTES)
        return PQC_ERROR_VERIFICATION_FAILED;
    if (signature_len == 0 || signature_len > sig->vtable->max_signature_size)
        return PQC_ERROR_VERIFICATION_FAILED;
    return sig->vtable->verify_mu(mu, signature, signature_len, public_key);
}
