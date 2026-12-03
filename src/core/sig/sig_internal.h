/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Internal Signature vtable and registration.
 */

#ifndef PQC_SIG_INTERNAL_H
#define PQC_SIG_INTERNAL_H

#include "pqc/common.h"
#include "pqc/sig.h"
#include "core/common/mem_internal.h"   /* PQC_STACK_WIPE_KIB */

typedef struct {
    const char *algorithm_name;
    pqc_security_level_t security_level;
    const char *nist_standard;
    int is_stateful;

    size_t public_key_size;
    size_t secret_key_size;
    size_t max_signature_size;

    pqc_status_t (*keygen)(uint8_t *pk, uint8_t *sk);
    pqc_status_t (*sign)(uint8_t *sig, size_t *siglen,
                         const uint8_t *msg, size_t msglen,
                         const uint8_t *sk);
    pqc_status_t (*verify)(const uint8_t *msg, size_t msglen,
                           const uint8_t *sig, size_t siglen,
                           const uint8_t *pk);
    /* For stateful schemes */
    pqc_status_t (*sign_stateful)(uint8_t *sig, size_t *siglen,
                                  const uint8_t *msg, size_t msglen,
                                  uint8_t *sk);
    /*
     * Context-string variants (FIPS 204 / FIPS 205 "ctx"). NULL for schemes
     * that have no context input; the dispatcher then accepts only an empty
     * context. Schemes that set these must make sign/verify equivalent to
     * calling them with an empty context.
     */
    pqc_status_t (*sign_ctx)(uint8_t *sig, size_t *siglen,
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *ctx, size_t ctxlen,
                             const uint8_t *sk);
    pqc_status_t (*verify_ctx)(const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *sig, size_t siglen,
                               const uint8_t *pk);

    /*
     * Deterministic key generation from a seed of seed_size bytes, for
     * schemes whose standard defines one (ML-DSA: xi, FIPS 204;
     * SLH-DSA: SK.seed || SK.prf || PK.seed, FIPS 205). 0 / NULL
     * otherwise. Must draw nothing from the RNG.
     */
    size_t seed_size;
    pqc_status_t (*keygen_from_seed)(uint8_t *pk, uint8_t *sk,
                                     const uint8_t *seed);

    /*
     * Pre-hash variants (HashML-DSA, HashSLH-DSA). oid_ph is the DER
     * encoding of the hash function's OID followed by PH(M); the scheme
     * signs M' = 0x01 || |ctx| || ctx || oid_ph. The dispatcher has
     * checked ctxlen <= 255. NULL for schemes without a pre-hash mode.
     */
    pqc_status_t (*sign_prehash)(uint8_t *sig, size_t *siglen,
                                 const uint8_t *oid_ph, size_t oid_ph_len,
                                 const uint8_t *ctx, size_t ctxlen,
                                 const uint8_t *sk);
    pqc_status_t (*verify_prehash)(const uint8_t *oid_ph, size_t oid_ph_len,
                                   const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t *sig, size_t siglen,
                                   const uint8_t *pk);
    /*
     * ML-DSA external mu: compute mu from pk, M and ctx; sign and verify
     * a given 64-byte mu. NULL for other schemes.
     */
    pqc_status_t (*compute_mu)(uint8_t *mu,
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *pk);
    pqc_status_t (*sign_mu)(uint8_t *sig, size_t *siglen,
                            const uint8_t *mu, const uint8_t *sk);
    pqc_status_t (*verify_mu)(const uint8_t *mu,
                              const uint8_t *sig, size_t siglen,
                              const uint8_t *pk);

    /*
     * Stateful schemes only (NULL otherwise): read and write the index of
     * the next one-time key in a secret key, for pqc_sig_stateful_*.
     *
     * sk_get_index checks that sk belongs to this parameter set
     * (PQC_ERROR_INVALID_KEY if not) and sets *index to the stored index
     * and *max_signatures to the number of one-time keys; an index equal
     * to *max_signatures is a valid, exhausted key.
     *
     * sk_set_index stores index, which must be at most max_signatures.
     */
    pqc_status_t (*sk_get_index)(const uint8_t *sk, uint64_t *index,
                                 uint64_t *max_signatures);
    pqc_status_t (*sk_set_index)(uint8_t *sk, uint64_t index);

    /*
     * Bytes of stack the dispatcher zeroes after keygen and signing
     * (pqc_stack_wipe), to overwrite the secret temporaries the algorithm
     * left in its stack frames. 0 means PQC_STACK_WIPE_DEFAULT. Set it for
     * an algorithm whose measured stack use is larger (docs/zeroization.md).
     */
    size_t stack_wipe_bytes;
} pqc_sig_vtable_t;

struct pqc_sig_s {
    const pqc_sig_vtable_t *vtable;
};

int pqc_sig_add_vtable(const pqc_sig_vtable_t *vt);
int pqc_sig_register_all(void);

/*
 * Zeroization at the dispatch layer (docs/zeroization.md), shared by sig.c
 * and sig_prehash.c:
 *  - after key generation and signing, zero the stack the algorithm used,
 *    which held its secret temporaries. Used in the public function itself,
 *    so the wipe starts where the algorithm's frames started;
 *  - when one fails, wipe the output it may have half-written: the secret
 *    key on keygen failure, the signature on signing failure. The secret
 *    key of a stateful scheme is the caller's state and is never wiped.
 */
#define SIG_STACK_WIPE(vt)                                                  \
    pqc_stack_wipe((vt)->stack_wipe_bytes ? (vt)->stack_wipe_bytes          \
                                          : PQC_STACK_WIPE_DEFAULT)

#define SIG_WIPE_FAILED_SIGNATURE(vt, sig, siglen)                          \
    do {                                                                    \
        pqc_memzero((sig), (vt)->max_signature_size);                       \
        *(siglen) = 0;                                                      \
    } while (0)

const pqc_sig_vtable_t *pqc_sig_find_vtable(const char *algorithm);

/* Algorithm family registration */
#ifdef PQC_ENABLE_SIG_MLDSA
int pqc_sig_mldsa_register(void);
#endif
#ifdef PQC_ENABLE_SIG_SLHDSA
int pqc_sig_slhdsa_register(void);
#endif
#ifdef PQC_ENABLE_SIG_FNDSA
int pqc_sig_fndsa_register(void);
#endif
#ifdef PQC_ENABLE_SIG_SPHINCSPLUS
int pqc_sig_sphincsplus_register(void);
#endif
#ifdef PQC_ENABLE_SIG_MAYO
int pqc_sig_mayo_register(void);
#endif
#ifdef PQC_ENABLE_SIG_UOV
int pqc_sig_uov_register(void);
#endif
#ifdef PQC_ENABLE_SIG_SNOVA
int pqc_sig_snova_register(void);
#endif
#ifdef PQC_ENABLE_SIG_CROSS
int pqc_sig_cross_register(void);
#endif
#ifdef PQC_ENABLE_SIG_LMS
int pqc_sig_lms_register(void);
#endif
#ifdef PQC_ENABLE_SIG_XMSS
int pqc_sig_xmss_register(void);
#endif

/* Hybrid SIG registration */
#if defined(PQC_ENABLE_HYBRID_SIG) || defined(PQC_ENABLE_HYBRID)
int pqc_hybrid_sig_register(void);
#endif

#define PQC_SIG_MAX_ALGORITHMS 128

#endif /* PQC_SIG_INTERNAL_H */
