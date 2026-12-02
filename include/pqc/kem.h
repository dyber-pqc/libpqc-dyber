/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file kem.h
 * @brief Unified key encapsulation mechanism (KEM) API.
 *
 * Every KEM, post-quantum or hybrid, is used the same way:
 *
 * @code
 * PQC_KEM *kem = pqc_kem_new(PQC_KEM_ML_KEM_768);
 * uint8_t *pk = malloc(pqc_kem_public_key_size(kem));
 * uint8_t *sk = malloc(pqc_kem_secret_key_size(kem));
 * uint8_t *ct = malloc(pqc_kem_ciphertext_size(kem));
 * uint8_t *ss = malloc(pqc_kem_shared_secret_size(kem));
 * pqc_kem_keygen(kem, pk, sk);        // recipient
 * pqc_kem_encaps(kem, ct, ss, pk);    // sender: ss is the shared secret
 * pqc_kem_decaps(kem, ss, ct, sk);    // recipient: the same ss
 * pqc_kem_free(kem);
 * @endcode
 *
 * Buffers are caller-allocated and must be at least the size the
 * corresponding size function returns. Sizes are fixed per algorithm.
 * Secret keys and shared secrets are the caller's to protect and wipe
 * (pqc_memzero()); the library wipes its own temporaries
 * (docs/zeroization.md).
 *
 * @par Thread safety
 * A ::PQC_KEM is read-only after pqc_kem_new(): any number of threads may
 * use the same one at once, and every operation is reentrant.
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

/** @brief An algorithm selected for KEM operations (opaque). */
typedef struct pqc_kem_s PQC_KEM;

/**
 * @brief Create a KEM context for an algorithm.
 * @param algorithm An algorithm name, e.g. ::PQC_KEM_ML_KEM_768 or a name
 *                  from pqc_kem_algorithm_name().
 * @return The context, to be released with pqc_kem_free(); NULL if
 *         @p algorithm is NULL, unknown, not built, or experimental while
 *         experimental algorithms are hidden (pqc_set_experimental()), or
 *         if allocation fails. Thread-safe.
 */
PQC_API PQC_KEM *pqc_kem_new(const char *algorithm);

/**
 * @brief Release a KEM context.
 * @param kem The context, or NULL (no-op). It holds no key material.
 * Thread-safe, but the context must no longer be in use.
 */
PQC_API void pqc_kem_free(PQC_KEM *kem);

/* -------------------------------------------------------------------------- */
/* KEM properties                                                              */
/* -------------------------------------------------------------------------- */

/**
 * @brief The algorithm's name.
 * @param kem The context.
 * @return A static string, or NULL if @p kem is NULL.
 */
PQC_API const char *pqc_kem_algorithm(const PQC_KEM *kem);

/**
 * @brief Size of a public (encapsulation) key, in bytes.
 * @param kem The context.
 * @return The size, or 0 if @p kem is NULL.
 */
PQC_API size_t pqc_kem_public_key_size(const PQC_KEM *kem);

/**
 * @brief Size of a secret (decapsulation) key, in bytes.
 * @param kem The context.
 * @return The size, or 0 if @p kem is NULL.
 */
PQC_API size_t pqc_kem_secret_key_size(const PQC_KEM *kem);

/**
 * @brief Size of a ciphertext, in bytes.
 * @param kem The context.
 * @return The size, or 0 if @p kem is NULL.
 */
PQC_API size_t pqc_kem_ciphertext_size(const PQC_KEM *kem);

/**
 * @brief Size of the shared secret, in bytes.
 * @param kem The context.
 * @return The size, or 0 if @p kem is NULL.
 */
PQC_API size_t pqc_kem_shared_secret_size(const PQC_KEM *kem);

/**
 * @brief The algorithm's NIST security category.
 * @param kem The context.
 * @return The category, or 0 if @p kem is NULL.
 */
PQC_API pqc_security_level_t pqc_kem_security_level(const PQC_KEM *kem);

/* -------------------------------------------------------------------------- */
/* KEM operations                                                              */
/* -------------------------------------------------------------------------- */

/**
 * @brief Generate a key pair.
 *
 * @param kem        The context.
 * @param public_key Output: pqc_kem_public_key_size() bytes.
 * @param secret_key Output: pqc_kem_secret_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_RNG_FAILED if the random number generator failed;
 *         ::PQC_ERROR_ALLOC if memory allocation failed. On any error both
 *         output buffers are zeroed.
 */
PQC_API pqc_status_t pqc_kem_keygen(const PQC_KEM *kem,
                                     uint8_t *public_key,
                                     uint8_t *secret_key);

/**
 * @brief Length of the algorithm's key-generation seed, in bytes.
 *
 * Some standards define the private key as a short seed from which the key
 * pair is derived: for ML-KEM it is the 64 bytes d || z of FIPS 203 section
 * 7.1, and ML-KEM.KeyGen_internal(d, z) expands it. RFC 9935 calls this the
 * "seed" private-key format and recommends storing it rather than the
 * expanded key. See pqc_kem_keygen_from_seed().
 *
 * @param kem The context.
 * @return The seed length, or 0 if the algorithm has no defined seed
 *         format (pqc_kem_keygen_from_seed() then returns
 *         ::PQC_ERROR_NOT_SUPPORTED) or if @p kem is NULL.
 */
PQC_API size_t pqc_kem_seed_size(const PQC_KEM *kem);

/**
 * @brief Deterministic key generation from a seed.
 *
 * Expands a seed of pqc_kem_seed_size() bytes into the key pair (for
 * ML-KEM, ML-KEM.KeyGen_internal(d, z) of FIPS 203 on the 64-byte seed
 * d || z; RFC 9935 "seed" private keys). pqc_kem_keygen() is equivalent to
 * drawing pqc_kem_seed_size() random bytes and calling this function.
 * Nothing is drawn from the RNG.
 *
 * The seed is secret: whoever has it has the private key.
 *
 * @param kem        The context.
 * @param public_key Output: pqc_kem_public_key_size() bytes.
 * @param secret_key Output: pqc_kem_secret_key_size() bytes, the expanded
 *                   decapsulation key.
 * @param seed       The seed, pqc_kem_seed_size() bytes.
 * @param seed_len   Its length; must equal pqc_kem_seed_size().
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL or
 *         @p seed_len is not pqc_kem_seed_size();
 *         ::PQC_ERROR_NOT_SUPPORTED if the algorithm has no defined seed
 *         format (pqc_kem_seed_size() returns 0);
 *         ::PQC_ERROR_ALLOC or ::PQC_ERROR_INTERNAL if the algorithm's key
 *         generation fails. This function does not wipe the output
 *         buffers on error; their contents are then unspecified.
 */
PQC_API pqc_status_t pqc_kem_keygen_from_seed(const PQC_KEM *kem,
                                               uint8_t *public_key,
                                               uint8_t *secret_key,
                                               const uint8_t *seed,
                                               size_t seed_len);

/**
 * @brief Encapsulate: make a fresh shared secret and its ciphertext for
 *        the holder of @p public_key.
 *
 * @param kem           The context.
 * @param ciphertext    Output: pqc_kem_ciphertext_size() bytes, to send.
 * @param shared_secret Output: pqc_kem_shared_secret_size() bytes.
 * @param public_key    The recipient's public key,
 *                      pqc_kem_public_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_INVALID_KEY if the public key fails the algorithm's
 *         checks (e.g. the FIPS 203 modulus check for ML-KEM);
 *         ::PQC_ERROR_RNG_FAILED if the random number generator failed;
 *         ::PQC_ERROR_INTERNAL or ::PQC_ERROR_ALLOC for other failures.
 *         On any error @p shared_secret is zeroed.
 */
PQC_API pqc_status_t pqc_kem_encaps(const PQC_KEM *kem,
                                     uint8_t *ciphertext,
                                     uint8_t *shared_secret,
                                     const uint8_t *public_key);

/**
 * @brief Decapsulate: recover the shared secret from a ciphertext.
 *
 * The KEMs use implicit rejection: a ciphertext that was not produced for
 * this key (corrupted or forged) still returns ::PQC_OK, with a
 * pseudorandom shared secret that will not match the sender's. The
 * protocol on top must therefore confirm the key (for example by using it
 * in authenticated encryption) rather than rely on the return code.
 *
 * @param kem           The context.
 * @param shared_secret Output: pqc_kem_shared_secret_size() bytes.
 * @param ciphertext    pqc_kem_ciphertext_size() bytes.
 * @param secret_key    The recipient's secret key,
 *                      pqc_kem_secret_key_size() bytes.
 * @return ::PQC_OK (also for an invalid ciphertext, see above);
 *         ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_INVALID_KEY if the secret key fails the algorithm's
 *         checks (e.g. the FIPS 203 hash check for ML-KEM);
 *         ::PQC_ERROR_INTERNAL for a hybrid whose classical share is
 *         degenerate (a low-order X25519 point). On any error
 *         @p shared_secret is zeroed.
 */
PQC_API pqc_status_t pqc_kem_decaps(const PQC_KEM *kem,
                                     uint8_t *shared_secret,
                                     const uint8_t *ciphertext,
                                     const uint8_t *secret_key);

#ifdef __cplusplus
}
#endif

#endif /* PQC_KEM_H */
