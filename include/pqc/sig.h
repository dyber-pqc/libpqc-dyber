/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file sig.h
 * @brief Unified digital signature API.
 *
 * Every signature scheme, post-quantum, stateful hash-based or hybrid, is
 * used the same way:
 *
 * @code
 * PQC_SIG *s = pqc_sig_new(PQC_SIG_ML_DSA_65);
 * uint8_t *pk  = malloc(pqc_sig_public_key_size(s));
 * uint8_t *sk  = malloc(pqc_sig_secret_key_size(s));
 * uint8_t *sig = malloc(pqc_sig_max_signature_size(s));
 * size_t siglen;
 * pqc_sig_keygen(s, pk, sk);
 * pqc_sig_sign(s, sig, &siglen, msg, msglen, sk);
 * if (pqc_sig_verify(s, msg, msglen, sig, siglen, pk) == PQC_OK) { ... }
 * pqc_sig_free(s);
 * @endcode
 *
 * Buffers are caller-allocated and must be at least the size the
 * corresponding size function returns. Signatures may be shorter than
 * pqc_sig_max_signature_size(); the signing functions report the length.
 * Message pointers must not be NULL, even for an empty message.
 *
 * Stateful schemes (LMS, XMSS; pqc_sig_is_stateful() returns 1) must be
 * signed with pqc_sig_sign_stateful(), which updates the secret key.
 *
 * @par Thread safety
 * A ::PQC_SIG is read-only after pqc_sig_new(): any number of threads may
 * use the same one at once, and keygen, sign and verify are reentrant.
 * The exception is the secret key of a stateful scheme, which
 * pqc_sig_sign_stateful() modifies: calls with the same key must be
 * serialised by the caller.
 */

#ifndef PQC_SIG_H
#define PQC_SIG_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Signature context                                                           */
/* -------------------------------------------------------------------------- */

/** @brief An algorithm selected for signature operations (opaque). */
typedef struct pqc_sig_s PQC_SIG;

/**
 * @brief Create a signature context for an algorithm.
 * @param algorithm An algorithm name, e.g. ::PQC_SIG_ML_DSA_65 or a name
 *                  from pqc_sig_algorithm_name().
 * @return The context, to be released with pqc_sig_free(); NULL if
 *         @p algorithm is NULL, unknown, not built, or experimental while
 *         experimental algorithms are hidden (pqc_set_experimental()), or
 *         if allocation fails. Thread-safe.
 */
PQC_API PQC_SIG *pqc_sig_new(const char *algorithm);

/**
 * @brief Release a signature context.
 * @param sig The context, or NULL (no-op). It holds no key material.
 * Thread-safe, but the context must no longer be in use.
 */
PQC_API void pqc_sig_free(PQC_SIG *sig);

/* -------------------------------------------------------------------------- */
/* Signature properties                                                        */
/* -------------------------------------------------------------------------- */

/**
 * @brief The algorithm's name.
 * @param sig The context.
 * @return A static string, or NULL if @p sig is NULL.
 */
PQC_API const char *pqc_sig_algorithm(const PQC_SIG *sig);

/**
 * @brief Size of a public key, in bytes.
 * @param sig The context.
 * @return The size, or 0 if @p sig is NULL.
 */
PQC_API size_t pqc_sig_public_key_size(const PQC_SIG *sig);

/**
 * @brief Size of a secret key, in bytes (for stateful schemes, including
 *        the state).
 * @param sig The context.
 * @return The size, or 0 if @p sig is NULL.
 */
PQC_API size_t pqc_sig_secret_key_size(const PQC_SIG *sig);

/**
 * @brief The largest signature the algorithm produces, in bytes: the size
 *        of the buffer to pass to the signing functions.
 * @param sig The context.
 * @return The size, or 0 if @p sig is NULL.
 */
PQC_API size_t pqc_sig_max_signature_size(const PQC_SIG *sig);

/**
 * @brief The algorithm's NIST security category.
 * @param sig The context.
 * @return The category, or 0 if @p sig is NULL.
 */
PQC_API pqc_security_level_t pqc_sig_security_level(const PQC_SIG *sig);

/**
 * @brief Whether the algorithm is stateful (LMS, XMSS).
 * @param sig The context.
 * @return 1 if signing must use pqc_sig_sign_stateful(), 0 otherwise
 *         (also if @p sig is NULL).
 */
PQC_API int pqc_sig_is_stateful(const PQC_SIG *sig);

/* -------------------------------------------------------------------------- */
/* Signature operations                                                        */
/* -------------------------------------------------------------------------- */

/**
 * @brief Generate a key pair.
 *
 * For stateful schemes this builds the whole Merkle tree, which takes long
 * for the larger heights (LMS H20/H25, XMSS 20).
 *
 * @param sig        The context.
 * @param public_key Output: pqc_sig_public_key_size() bytes.
 * @param secret_key Output: pqc_sig_secret_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_RNG_FAILED if the random number generator failed;
 *         ::PQC_ERROR_ALLOC if memory allocation failed. On any error both
 *         output buffers are zeroed.
 */
PQC_API pqc_status_t pqc_sig_keygen(const PQC_SIG *sig,
                                     uint8_t *public_key,
                                     uint8_t *secret_key);

/**
 * @brief Sign a message (stateless schemes).
 *
 * For ML-DSA and SLH-DSA this is pure signing (FIPS 204 / FIPS 205) with
 * an empty context string; see pqc_sig_sign_ctx(). Schemes with a
 * randomised or hedged mode use it, so signing the same message twice
 * gives different signatures.
 *
 * @param sig           The context.
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @param secret_key    The signer's secret key,
 *                      pqc_sig_secret_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_NOT_SUPPORTED for a stateful scheme;
 *         ::PQC_ERROR_RNG_FAILED if the random number generator failed;
 *         ::PQC_ERROR_INVALID_KEY if the secret key is malformed;
 *         ::PQC_ERROR_ALLOC, ::PQC_ERROR_INTERNAL or ::PQC_ERROR for other
 *         failures (e.g. MAYO finding no solution within its attempt
 *         limit). On any error after the arguments were checked, the
 *         signature buffer is zeroed and @p signature_len set to 0.
 */
PQC_API pqc_status_t pqc_sig_sign(const PQC_SIG *sig,
                                   uint8_t *signature,
                                   size_t *signature_len,
                                   const uint8_t *message,
                                   size_t message_len,
                                   const uint8_t *secret_key);

/**
 * @brief Verify a signature.
 *
 * @param sig           The context.
 * @param message       The message that was signed (not NULL, even if
 *                      empty).
 * @param message_len   Its length in bytes.
 * @param signature     The signature to verify.
 * @param signature_len Its length; anything longer than
 *                      pqc_sig_max_signature_size() is rejected.
 * @param public_key    The signer's public key,
 *                      pqc_sig_public_key_size() bytes.
 * @return ::PQC_OK if the signature is valid;
 *         ::PQC_ERROR_VERIFICATION_FAILED if it is not;
 *         ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL (and, for some
 *         schemes, for a signature of the wrong length). Treat every value
 *         other than ::PQC_OK as an invalid signature.
 */
PQC_API pqc_status_t pqc_sig_verify(const PQC_SIG *sig,
                                     const uint8_t *message,
                                     size_t message_len,
                                     const uint8_t *signature,
                                     size_t signature_len,
                                     const uint8_t *public_key);

/**
 * @brief Sign with a context string.
 *
 * ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) sign the message together with a
 * context string of 0 to 255 bytes chosen by the application, so that a
 * signature made for one purpose cannot be replayed as valid for another.
 * pqc_sig_sign() / pqc_sig_verify() are these functions with an empty
 * context.
 *
 * For algorithms without a context input, an empty context is accepted and
 * behaves exactly like pqc_sig_sign() / pqc_sig_verify(); a non-empty one
 * returns PQC_ERROR_NOT_SUPPORTED rather than being silently ignored.
 * A context longer than 255 bytes is PQC_ERROR_INVALID_ARGUMENT when
 * signing and PQC_ERROR_VERIFICATION_FAILED when verifying.
 *
 * @param sig           The context.
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @param context       The context string; may be NULL if
 *                      @p context_len is 0.
 * @param context_len   Its length, 0 to 255.
 * @param secret_key    The signer's secret key.
 * @return As pqc_sig_sign(), plus ::PQC_ERROR_INVALID_ARGUMENT for a
 *         context over 255 bytes and ::PQC_ERROR_NOT_SUPPORTED for a
 *         non-empty context with an algorithm that has none. On any error
 *         after the arguments were checked, the signature buffer is zeroed
 *         and @p signature_len set to 0.
 */
PQC_API pqc_status_t pqc_sig_sign_ctx(const PQC_SIG *sig,
                                       uint8_t *signature,
                                       size_t *signature_len,
                                       const uint8_t *message,
                                       size_t message_len,
                                       const uint8_t *context,
                                       size_t context_len,
                                       const uint8_t *secret_key);

/**
 * @brief Verify a signature made with a context string (see
 *        pqc_sig_sign_ctx()).
 *
 * @param sig           The context.
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @param context       The context string the signer used; may be NULL
 *                      if @p context_len is 0.
 * @param context_len   Its length.
 * @param signature     The signature.
 * @param signature_len Its length in bytes.
 * @param public_key    The signer's public key.
 * @return ::PQC_OK if valid; ::PQC_ERROR_VERIFICATION_FAILED if not (also
 *         for a context over 255 bytes); ::PQC_ERROR_INVALID_ARGUMENT if a
 *         pointer is NULL; ::PQC_ERROR_NOT_SUPPORTED for a non-empty
 *         context with an algorithm that has none. Treat every value other
 *         than ::PQC_OK as an invalid signature.
 */
PQC_API pqc_status_t pqc_sig_verify_ctx(const PQC_SIG *sig,
                                         const uint8_t *message,
                                         size_t message_len,
                                         const uint8_t *context,
                                         size_t context_len,
                                         const uint8_t *signature,
                                         size_t signature_len,
                                         const uint8_t *public_key);

/**
 * @brief Sign with a stateful scheme (LMS, XMSS), advancing the key.
 *
 * Each signature uses a one-time key; the index of the next one is part of
 * @p secret_key and is advanced in place. Reusing an index, for example by
 * restoring an old copy of the key from a backup or signing from two
 * copies at once, breaks the scheme's security. Store the updated key
 * durably before releasing the signature.
 *
 * @param sig           The context (a stateful algorithm).
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @param secret_key    The secret key and state, updated in place.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_NOT_SUPPORTED for a stateless algorithm;
 *         ::PQC_ERROR_STATE_EXHAUSTED when every one-time key has been
 *         used; ::PQC_ERROR_INVALID_KEY for a key of another parameter set
 *         or format; ::PQC_ERROR_ALLOC if memory allocation failed. On any
 *         error after the arguments were checked, the signature buffer is
 *         zeroed and @p signature_len set to 0; @p secret_key is never
 *         wiped.
 * @par Thread safety
 * Not thread-safe for the same @p secret_key: serialise calls per key.
 */
PQC_API pqc_status_t pqc_sig_sign_stateful(const PQC_SIG *sig,
                                            uint8_t *signature,
                                            size_t *signature_len,
                                            const uint8_t *message,
                                            size_t message_len,
                                            uint8_t *secret_key);

#ifdef __cplusplus
}
#endif

#endif /* PQC_SIG_H */
