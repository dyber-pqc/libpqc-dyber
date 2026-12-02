/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Unified Signature dispatcher and algorithm registry.
 */

#include <string.h>
#include <stdlib.h>

#include "pqc/sig.h"
#include "pqc/algorithms.h"
#include "pqc/common.h"
#include "pqc/pqc_config.h"
#include "core/sig/sig_internal.h"
#include "core/common/once.h"
#include "core/common/mem_internal.h"

/*
 * Zeroization at the dispatch layer (docs/zeroization.md):
 *  - after key generation and signing, zero the stack the algorithm used,
 *    which held its secret temporaries (seeds, the expanded secret key,
 *    masking vectors, one-time keys). Called from the public function
 *    itself, not a helper, so that the wipe starts where the algorithm's
 *    frames started;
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

static const pqc_sig_vtable_t *sig_vtables[PQC_SIG_MAX_ALGORITHMS];
/* Set for algorithms known not to work; see pqc_set_experimental(). */
static unsigned char sig_experimental[PQC_SIG_MAX_ALGORITHMS];
static int sig_count = 0;
static int sig_registering_experimental = 0;

int pqc_sig_add_vtable(const pqc_sig_vtable_t *vt) {
    if (sig_count >= PQC_SIG_MAX_ALGORITHMS) {
        return -1;
    }
    sig_experimental[sig_count] = (unsigned char)sig_registering_experimental;
    sig_vtables[sig_count++] = vt;
    return 0;
}

/* Register an algorithm family that is known not to work. */
#define REGISTER_EXPERIMENTAL(call) do { \
        sig_registering_experimental = 1;   \
        (void)(call);                        \
        sig_registering_experimental = 0;   \
    } while (0)

static int sig_visible(int i) {
    return !sig_experimental[i] || pqc_experimental_enabled();
}

/*
 * Fills the registry. Runs exactly once, under sig_register_once():
 * every lookup calls pqc_sig_register_all() first, possibly from several
 * threads at once, and none may see a half-filled table.
 */
static void sig_register_all_once(void) {

#ifdef PQC_ENABLE_SIG_MLDSA
    pqc_sig_mldsa_register();
#endif
#ifdef PQC_ENABLE_SIG_SLHDSA
    pqc_sig_slhdsa_register();
#endif
#ifdef PQC_ENABLE_SIG_FNDSA
    pqc_sig_fndsa_register();
#endif
#ifdef PQC_ENABLE_SIG_SPHINCSPLUS
    pqc_sig_sphincsplus_register();
#endif
#ifdef PQC_ENABLE_SIG_MAYO
    pqc_sig_mayo_register();
#endif
#ifdef PQC_ENABLE_SIG_UOV
    pqc_sig_uov_register();
#endif
#ifdef PQC_ENABLE_SIG_SNOVA
    REGISTER_EXPERIMENTAL(pqc_sig_snova_register());
#endif
#ifdef PQC_ENABLE_SIG_CROSS
    pqc_sig_cross_register();
#endif
#ifdef PQC_ENABLE_SIG_LMS
    pqc_sig_lms_register();
#endif
#ifdef PQC_ENABLE_SIG_XMSS
    pqc_sig_xmss_register();
#endif
#if defined(PQC_ENABLE_HYBRID_SIG) || defined(PQC_ENABLE_HYBRID)
    pqc_hybrid_sig_register();
#endif

}

PQC_DEFINE_ONCE(sig_register_once, sig_register_all_once)

int pqc_sig_register_all(void) {
    sig_register_once();
    return 0;
}

const pqc_sig_vtable_t *pqc_sig_find_vtable(const char *algorithm) {
    pqc_sig_register_all();
    for (int i = 0; i < sig_count; i++) {
        if (strcmp(sig_vtables[i]->algorithm_name, algorithm) == 0) {
            return sig_visible(i) ? sig_vtables[i] : NULL;
        }
    }
    return NULL;
}

/* Public API */

PQC_SIG *pqc_sig_new(const char *algorithm) {
    if (!algorithm) return NULL;

    const pqc_sig_vtable_t *vt = pqc_sig_find_vtable(algorithm);
    if (!vt) return NULL;

    PQC_SIG *sig = (PQC_SIG *)calloc(1, sizeof(PQC_SIG));
    if (!sig) return NULL;

    sig->vtable = vt;
    return sig;
}

void pqc_sig_free(PQC_SIG *sig) {
    if (sig) {
        volatile uint8_t *p = (volatile uint8_t *)sig;
        for (size_t i = 0; i < sizeof(PQC_SIG); i++) {
            p[i] = 0;
        }
        free(sig);
    }
}

const char *pqc_sig_algorithm(const PQC_SIG *sig) {
    return sig ? sig->vtable->algorithm_name : NULL;
}

size_t pqc_sig_public_key_size(const PQC_SIG *sig) {
    return sig ? sig->vtable->public_key_size : 0;
}

size_t pqc_sig_secret_key_size(const PQC_SIG *sig) {
    return sig ? sig->vtable->secret_key_size : 0;
}

size_t pqc_sig_max_signature_size(const PQC_SIG *sig) {
    return sig ? sig->vtable->max_signature_size : 0;
}

pqc_security_level_t pqc_sig_security_level(const PQC_SIG *sig) {
    return sig ? sig->vtable->security_level : 0;
}

int pqc_sig_is_stateful(const PQC_SIG *sig) {
    return sig ? sig->vtable->is_stateful : 0;
}

pqc_status_t pqc_sig_keygen(const PQC_SIG *sig, uint8_t *pk, uint8_t *sk) {
    pqc_status_t rc;
    if (!sig || !pk || !sk) return PQC_ERROR_INVALID_ARGUMENT;
    rc = sig->vtable->keygen(pk, sk);
    SIG_STACK_WIPE(sig->vtable);
    if (rc != PQC_OK) {
        pqc_memzero(sk, sig->vtable->secret_key_size);
        pqc_memzero(pk, sig->vtable->public_key_size);
    }
    return rc;
}

size_t pqc_sig_seed_size(const PQC_SIG *sig) {
    return (sig && sig->vtable->keygen_from_seed) ? sig->vtable->seed_size : 0;
}

pqc_status_t pqc_sig_keygen_from_seed(const PQC_SIG *sig,
                                       uint8_t *pk, uint8_t *sk,
                                       const uint8_t *seed, size_t seed_len) {
    if (!sig || !pk || !sk || !seed) return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->keygen_from_seed) return PQC_ERROR_NOT_SUPPORTED;
    if (seed_len != sig->vtable->seed_size) return PQC_ERROR_INVALID_ARGUMENT;
    return sig->vtable->keygen_from_seed(pk, sk, seed);
}

pqc_status_t pqc_sig_sign(const PQC_SIG *sig,
                           uint8_t *signature, size_t *signature_len,
                           const uint8_t *message, size_t message_len,
                           const uint8_t *secret_key) {
    pqc_status_t rc;
    if (!sig || !signature || !signature_len || !message || !secret_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    /*
     * Stateful schemes (LMS, XMSS) leave .sign NULL and are signed through
     * pqc_sig_sign_stateful() instead. Without this guard, calling the
     * stateless entry point on one of them dereferences a NULL function
     * pointer rather than reporting the misuse.
     */
    if (!sig->vtable->sign)
        return PQC_ERROR_NOT_SUPPORTED;
    rc = sig->vtable->sign(signature, signature_len, message, message_len,
                           secret_key);
    SIG_STACK_WIPE(sig->vtable);
    if (rc != PQC_OK)
        SIG_WIPE_FAILED_SIGNATURE(sig->vtable, signature, signature_len);
    return rc;
}

pqc_status_t pqc_sig_verify(const PQC_SIG *sig,
                             const uint8_t *message, size_t message_len,
                             const uint8_t *signature, size_t signature_len,
                             const uint8_t *public_key) {
    if (!sig || !message || !signature || !public_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    /*
     * signature_len is attacker-controlled in any realistic deployment.
     * Reject anything longer than the algorithm can produce before
     * dispatching; each implementation additionally validates its own
     * exact or minimum length.
     */
    if (signature_len == 0 || signature_len > sig->vtable->max_signature_size)
        return PQC_ERROR_VERIFICATION_FAILED;
    return sig->vtable->verify(message, message_len, signature, signature_len,
                               public_key);
}

/* FIPS 204 / FIPS 205: ctx is length-prefixed in a single byte. */
#define PQC_SIG_MAX_CTX_BYTES 255

pqc_status_t pqc_sig_sign_ctx(const PQC_SIG *sig,
                               uint8_t *signature, size_t *signature_len,
                               const uint8_t *message, size_t message_len,
                               const uint8_t *context, size_t context_len,
                               const uint8_t *secret_key) {
    if (!sig || !signature || !signature_len || !message || !secret_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len > PQC_SIG_MAX_CTX_BYTES || (context_len && !context))
        return PQC_ERROR_INVALID_ARGUMENT;
    if (sig->vtable->sign_ctx) {
        pqc_status_t rc = sig->vtable->sign_ctx(signature, signature_len,
                                                message, message_len,
                                                context, context_len,
                                                secret_key);
        SIG_STACK_WIPE(sig->vtable);
        if (rc != PQC_OK)
            SIG_WIPE_FAILED_SIGNATURE(sig->vtable, signature, signature_len);
        return rc;
    }
    /* No context input: refuse a non-empty one instead of dropping it,
     * which would let the caller believe it was bound into the signature. */
    if (context_len)
        return PQC_ERROR_NOT_SUPPORTED;
    return pqc_sig_sign(sig, signature, signature_len,
                        message, message_len, secret_key);
}

pqc_status_t pqc_sig_verify_ctx(const PQC_SIG *sig,
                                 const uint8_t *message, size_t message_len,
                                 const uint8_t *context, size_t context_len,
                                 const uint8_t *signature, size_t signature_len,
                                 const uint8_t *public_key) {
    if (!sig || !message || !signature || !public_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len && !context)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (context_len > PQC_SIG_MAX_CTX_BYTES)
        return PQC_ERROR_VERIFICATION_FAILED;
    if (sig->vtable->verify_ctx) {
        if (signature_len == 0 ||
            signature_len > sig->vtable->max_signature_size)
            return PQC_ERROR_VERIFICATION_FAILED;
        return sig->vtable->verify_ctx(message, message_len,
                                       context, context_len,
                                       signature, signature_len, public_key);
    }
    if (context_len)
        return PQC_ERROR_NOT_SUPPORTED;
    return pqc_sig_verify(sig, message, message_len,
                          signature, signature_len, public_key);
}

pqc_status_t pqc_sig_sign_stateful(const PQC_SIG *sig,
                                    uint8_t *signature, size_t *signature_len,
                                    const uint8_t *message, size_t message_len,
                                    uint8_t *secret_key) {
    pqc_status_t rc;
    if (!sig || !signature || !signature_len || !message || !secret_key)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (!sig->vtable->is_stateful || !sig->vtable->sign_stateful)
        return PQC_ERROR_NOT_SUPPORTED;
    rc = sig->vtable->sign_stateful(signature, signature_len, message,
                                    message_len, secret_key);
    SIG_STACK_WIPE(sig->vtable);
    if (rc != PQC_OK)
        SIG_WIPE_FAILED_SIGNATURE(sig->vtable, signature, signature_len);
    return rc;
}

int pqc_sig_algorithm_count(void) {
    int n = 0;
    pqc_sig_register_all();
    for (int i = 0; i < sig_count; i++)
        n += sig_visible(i);
    return n;
}

const char *pqc_sig_algorithm_name(int index) {
    pqc_sig_register_all();
    if (index < 0) return NULL;
    for (int i = 0; i < sig_count; i++) {
        if (!sig_visible(i)) continue;
        if (index-- == 0) return sig_vtables[i]->algorithm_name;
    }
    return NULL;
}

int pqc_sig_is_experimental(const char *algorithm) {
    if (!algorithm) return 0;
    pqc_sig_register_all();
    for (int i = 0; i < sig_count; i++) {
        if (strcmp(sig_vtables[i]->algorithm_name, algorithm) == 0)
            return sig_experimental[i];
    }
    return 0;
}

int pqc_sig_is_enabled(const char *algorithm) {
    return pqc_sig_find_vtable(algorithm) != NULL;
}
