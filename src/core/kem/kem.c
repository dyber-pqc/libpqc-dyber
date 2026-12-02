/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Unified KEM dispatcher and algorithm registry.
 */

#include <string.h>
#include <stdlib.h>

#include "pqc/kem.h"
#include "pqc/algorithms.h"
#include "pqc/common.h"
#include "pqc/pqc_config.h"
#include "core/kem/kem_internal.h"
#include "core/common/once.h"
#include "core/common/mem_internal.h"

/*
 * Zeroization at the dispatch layer (docs/zeroization.md):
 *  - after keygen, encaps and decaps, zero the stack the algorithm used,
 *    which held its secret temporaries (seeds, noise, the re-encryption in
 *    decapsulation). Called from the public function itself, not a helper,
 *    so that the wipe starts where the algorithm's frames started;
 *  - when one fails, wipe the secret output it may have half-written.
 */
#define KEM_STACK_WIPE(vt)                                                  \
    pqc_stack_wipe((vt)->stack_wipe_bytes ? (vt)->stack_wipe_bytes          \
                                          : PQC_STACK_WIPE_DEFAULT)

static const pqc_kem_vtable_t *kem_vtables[PQC_KEM_MAX_ALGORITHMS];
/* Set for algorithms known not to work; see pqc_set_experimental(). */
static unsigned char kem_experimental[PQC_KEM_MAX_ALGORITHMS];
static int kem_count = 0;
static int kem_registering_experimental = 0;

int pqc_kem_add_vtable(const pqc_kem_vtable_t *vt) {
    if (kem_count >= PQC_KEM_MAX_ALGORITHMS) {
        return -1;
    }
    kem_experimental[kem_count] = (unsigned char)kem_registering_experimental;
    kem_vtables[kem_count++] = vt;
    return 0;
}

/* Register an algorithm family that is known not to work. */
#define REGISTER_EXPERIMENTAL(call) do { \
        kem_registering_experimental = 1;   \
        (void)(call);                        \
        kem_registering_experimental = 0;   \
    } while (0)

static int kem_visible(int i) {
    return !kem_experimental[i] || pqc_experimental_enabled();
}

/*
 * Fills the registry. Runs exactly once, under kem_register_once():
 * every lookup calls pqc_kem_register_all() first, possibly from several
 * threads at once, and none may see a half-filled table.
 */
static void kem_register_all_once(void) {

#ifdef PQC_ENABLE_KEM_MLKEM
    pqc_kem_mlkem_register();
#endif
#ifdef PQC_ENABLE_KEM_HQC
    pqc_kem_hqc_register();
#endif
#ifdef PQC_ENABLE_KEM_BIKE
    pqc_kem_bike_register();
#endif
#ifdef PQC_ENABLE_KEM_MCELIECE
    pqc_kem_mceliece_register();
#endif
#ifdef PQC_ENABLE_KEM_FRODO
    pqc_kem_frodo_register();
#endif
#ifdef PQC_ENABLE_KEM_NTRU
    pqc_kem_ntru_register();
#endif
#ifdef PQC_ENABLE_KEM_NTRUPRIME
    pqc_kem_ntruprime_register();
#endif
#if defined(PQC_ENABLE_HYBRID_KEM) || defined(PQC_ENABLE_HYBRID)
    pqc_hybrid_kem_register();
#endif

}

PQC_DEFINE_ONCE(kem_register_once, kem_register_all_once)

int pqc_kem_register_all(void) {
    kem_register_once();
    return 0;
}

const pqc_kem_vtable_t *pqc_kem_find_vtable(const char *algorithm) {
    pqc_kem_register_all();
    for (int i = 0; i < kem_count; i++) {
        if (strcmp(kem_vtables[i]->algorithm_name, algorithm) == 0) {
            return kem_visible(i) ? kem_vtables[i] : NULL;
        }
    }
    return NULL;
}

/* Public API */

PQC_KEM *pqc_kem_new(const char *algorithm) {
    if (!algorithm) return NULL;

    const pqc_kem_vtable_t *vt = pqc_kem_find_vtable(algorithm);
    if (!vt) return NULL;

    PQC_KEM *kem = (PQC_KEM *)calloc(1, sizeof(PQC_KEM));
    if (!kem) return NULL;

    kem->vtable = vt;
    return kem;
}

void pqc_kem_free(PQC_KEM *kem) {
    if (kem) {
        /* Zeroize before freeing */
        volatile uint8_t *p = (volatile uint8_t *)kem;
        for (size_t i = 0; i < sizeof(PQC_KEM); i++) {
            p[i] = 0;
        }
        free(kem);
    }
}

const char *pqc_kem_algorithm(const PQC_KEM *kem) {
    return kem ? kem->vtable->algorithm_name : NULL;
}

size_t pqc_kem_public_key_size(const PQC_KEM *kem) {
    return kem ? kem->vtable->public_key_size : 0;
}

size_t pqc_kem_secret_key_size(const PQC_KEM *kem) {
    return kem ? kem->vtable->secret_key_size : 0;
}

size_t pqc_kem_ciphertext_size(const PQC_KEM *kem) {
    return kem ? kem->vtable->ciphertext_size : 0;
}

size_t pqc_kem_shared_secret_size(const PQC_KEM *kem) {
    return kem ? kem->vtable->shared_secret_size : 0;
}

pqc_security_level_t pqc_kem_security_level(const PQC_KEM *kem) {
    return kem ? kem->vtable->security_level : 0;
}

pqc_status_t pqc_kem_keygen(const PQC_KEM *kem, uint8_t *pk, uint8_t *sk) {
    pqc_status_t rc;
    if (!kem || !pk || !sk) return PQC_ERROR_INVALID_ARGUMENT;
    rc = kem->vtable->keygen(pk, sk);
    KEM_STACK_WIPE(kem->vtable);
    if (rc != PQC_OK) {
        pqc_memzero(sk, kem->vtable->secret_key_size);
        pqc_memzero(pk, kem->vtable->public_key_size);
    }
    return rc;
}

size_t pqc_kem_seed_size(const PQC_KEM *kem) {
    return (kem && kem->vtable->keygen_from_seed) ? kem->vtable->seed_size : 0;
}

pqc_status_t pqc_kem_keygen_from_seed(const PQC_KEM *kem,
                                       uint8_t *pk, uint8_t *sk,
                                       const uint8_t *seed, size_t seed_len) {
    pqc_status_t rc;
    if (!kem || !pk || !sk || !seed) return PQC_ERROR_INVALID_ARGUMENT;
    if (!kem->vtable->keygen_from_seed) return PQC_ERROR_NOT_SUPPORTED;
    if (seed_len != kem->vtable->seed_size) return PQC_ERROR_INVALID_ARGUMENT;
    rc = kem->vtable->keygen_from_seed(pk, sk, seed);
    KEM_STACK_WIPE(kem->vtable);
    if (rc != PQC_OK) {
        pqc_memzero(sk, kem->vtable->secret_key_size);
        pqc_memzero(pk, kem->vtable->public_key_size);
    }
    return rc;
}

pqc_status_t pqc_kem_encaps(const PQC_KEM *kem, uint8_t *ct, uint8_t *ss,
                             const uint8_t *pk) {
    pqc_status_t rc;
    if (!kem || !ct || !ss || !pk) return PQC_ERROR_INVALID_ARGUMENT;
    rc = kem->vtable->encaps(ct, ss, pk);
    KEM_STACK_WIPE(kem->vtable);
    if (rc != PQC_OK)
        pqc_memzero(ss, kem->vtable->shared_secret_size);
    return rc;
}

pqc_status_t pqc_kem_decaps(const PQC_KEM *kem, uint8_t *ss, const uint8_t *ct,
                             const uint8_t *sk) {
    pqc_status_t rc;
    if (!kem || !ss || !ct || !sk) return PQC_ERROR_INVALID_ARGUMENT;
    rc = kem->vtable->decaps(ss, ct, sk);
    KEM_STACK_WIPE(kem->vtable);
    if (rc != PQC_OK)
        pqc_memzero(ss, kem->vtable->shared_secret_size);
    return rc;
}

int pqc_kem_algorithm_count(void) {
    int n = 0;
    pqc_kem_register_all();
    for (int i = 0; i < kem_count; i++)
        n += kem_visible(i);
    return n;
}

const char *pqc_kem_algorithm_name(int index) {
    pqc_kem_register_all();
    if (index < 0) return NULL;
    for (int i = 0; i < kem_count; i++) {
        if (!kem_visible(i)) continue;
        if (index-- == 0) return kem_vtables[i]->algorithm_name;
    }
    return NULL;
}

int pqc_kem_is_experimental(const char *algorithm) {
    if (!algorithm) return 0;
    pqc_kem_register_all();
    for (int i = 0; i < kem_count; i++) {
        if (strcmp(kem_vtables[i]->algorithm_name, algorithm) == 0)
            return kem_experimental[i];
    }
    return 0;
}

int pqc_kem_is_enabled(const char *algorithm) {
    return pqc_kem_find_vtable(algorithm) != NULL;
}
