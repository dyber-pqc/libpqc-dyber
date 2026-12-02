/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Unified Key Encapsulation Mechanism (KEM) API.
 */

#ifndef PQC_KEM_H
#define PQC_KEM_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* KEM context                                                                 */
/* -------------------------------------------------------------------------- */

typedef struct pqc_kem_s PQC_KEM;

/* Create a new KEM context for the specified algorithm */
PQC_API PQC_KEM *pqc_kem_new(const char *algorithm);

/* Free a KEM context (zeroizes internal state) */
PQC_API void pqc_kem_free(PQC_KEM *kem);

/* -------------------------------------------------------------------------- */
/* KEM properties                                                              */
/* -------------------------------------------------------------------------- */

PQC_API const char *pqc_kem_algorithm(const PQC_KEM *kem);
PQC_API size_t pqc_kem_public_key_size(const PQC_KEM *kem);
PQC_API size_t pqc_kem_secret_key_size(const PQC_KEM *kem);
PQC_API size_t pqc_kem_ciphertext_size(const PQC_KEM *kem);
PQC_API size_t pqc_kem_shared_secret_size(const PQC_KEM *kem);
PQC_API pqc_security_level_t pqc_kem_security_level(const PQC_KEM *kem);

/* -------------------------------------------------------------------------- */
/* KEM operations                                                              */
/* -------------------------------------------------------------------------- */

/*
 * Generate a keypair.
 *   public_key: buffer of pqc_kem_public_key_size() bytes (output)
 *   secret_key: buffer of pqc_kem_secret_key_size() bytes (output)
 */
PQC_API pqc_status_t pqc_kem_keygen(const PQC_KEM *kem,
                                     uint8_t *public_key,
                                     uint8_t *secret_key);

/*
 * Deterministic key generation from a seed.
 *
 * Some standards define the private key as a short seed from which the key
 * pair is derived: for ML-KEM it is the 64 bytes d || z of FIPS 203 section
 * 7.1, and ML-KEM.KeyGen_internal(d, z) expands it. RFC 9935 calls this the
 * "seed" private-key format and recommends storing it rather than the
 * expanded key. pqc_kem_keygen() is equivalent to drawing seed_size random
 * bytes and calling this function.
 *
 * pqc_kem_seed_size() returns the seed length, or 0 if the algorithm has no
 * defined seed format, in which case pqc_kem_keygen_from_seed() returns
 * PQC_ERROR_NOT_SUPPORTED. A seed of the wrong length is
 * PQC_ERROR_INVALID_ARGUMENT. The seed is secret: whoever has it has the
 * private key. Nothing is drawn from the RNG.
 *
 *   public_key: buffer of pqc_kem_public_key_size() bytes (output)
 *   secret_key: buffer of pqc_kem_secret_key_size() bytes (output; the
 *               expanded decapsulation key)
 */
PQC_API size_t pqc_kem_seed_size(const PQC_KEM *kem);

PQC_API pqc_status_t pqc_kem_keygen_from_seed(const PQC_KEM *kem,
                                               uint8_t *public_key,
                                               uint8_t *secret_key,
                                               const uint8_t *seed,
                                               size_t seed_len);

/*
 * Encapsulate: generate shared secret and ciphertext from public key.
 *   ciphertext:    buffer of pqc_kem_ciphertext_size() bytes (output)
 *   shared_secret: buffer of pqc_kem_shared_secret_size() bytes (output)
 *   public_key:    the recipient's public key
 */
PQC_API pqc_status_t pqc_kem_encaps(const PQC_KEM *kem,
                                     uint8_t *ciphertext,
                                     uint8_t *shared_secret,
                                     const uint8_t *public_key);

/*
 * Decapsulate: recover shared secret from ciphertext using secret key.
 *   shared_secret: buffer of pqc_kem_shared_secret_size() bytes (output)
 *   ciphertext:    the ciphertext from encapsulation
 *   secret_key:    the recipient's secret key
 */
PQC_API pqc_status_t pqc_kem_decaps(const PQC_KEM *kem,
                                     uint8_t *shared_secret,
                                     const uint8_t *ciphertext,
                                     const uint8_t *secret_key);

#ifdef __cplusplus
}
#endif

#endif /* PQC_KEM_H */
