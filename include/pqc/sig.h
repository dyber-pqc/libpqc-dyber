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
 * @brief Length of the algorithm's key-generation seed, in bytes.
 *
 * The seed is the short private key from which the key pair is derived:
 *   - ML-DSA: the 32-byte seed xi of FIPS 204 (ML-DSA.KeyGen_internal);
 *     RFC 9881 calls it the "seed" private-key format.
 *   - SLH-DSA: the 3n bytes SK.seed || SK.prf || PK.seed of FIPS 205
 *     (slh_keygen_internal); n = 16, 24 or 32.
 *
 * See pqc_sig_keygen_from_seed().
 *
 * @param sig The context.
 * @return The seed length, or 0 if the algorithm has no defined seed
 *         format (pqc_sig_keygen_from_seed() then returns
 *         ::PQC_ERROR_NOT_SUPPORTED; always so for the stateful schemes) or
 *         if @p sig is NULL.
 */
PQC_API size_t pqc_sig_seed_size(const PQC_SIG *sig);

/**
 * @brief Deterministic key generation from a seed.
 *
 * Expands a seed of pqc_sig_seed_size() bytes into the key pair (the
 * ML-DSA seed xi or the SLH-DSA SK.seed || SK.prf || PK.seed; see
 * pqc_sig_seed_size()). pqc_sig_keygen() is equivalent to drawing
 * pqc_sig_seed_size() random bytes and calling this function. Nothing is
 * drawn from the RNG.
 *
 * The seed is secret: whoever has it has the private key.
 *
 * @param sig        The context.
 * @param public_key Output: pqc_sig_public_key_size() bytes.
 * @param secret_key Output: pqc_sig_secret_key_size() bytes, the expanded
 *                   secret key.
 * @param seed       The seed, pqc_sig_seed_size() bytes.
 * @param seed_len   Its length; must equal pqc_sig_seed_size().
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL or
 *         @p seed_len is not pqc_sig_seed_size();
 *         ::PQC_ERROR_NOT_SUPPORTED if the algorithm has no defined seed
 *         format (pqc_sig_seed_size() returns 0), which includes every
 *         stateful scheme; ::PQC_ERROR_ALLOC or ::PQC_ERROR_INTERNAL if the
 *         algorithm's key generation fails. If key generation itself
 *         fails, both key buffers are zeroed.
 */
PQC_API pqc_status_t pqc_sig_keygen_from_seed(const PQC_SIG *sig,
                                               uint8_t *public_key,
                                               uint8_t *secret_key,
                                               const uint8_t *seed,
                                               size_t seed_len);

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

/* -------------------------------------------------------------------------- */
/* Pre-hash signing: HashML-DSA (FIPS 204 5.4) and HashSLH-DSA (FIPS 205 10.2) */
/* -------------------------------------------------------------------------- */

/**
 * @brief The hash functions FIPS 204 and FIPS 205 approve for pre-hashing.
 *
 * The signature binds the function's OID, so a signature made with one
 * does not verify with another. SHAKE128 and SHAKE256 are used with
 * 256-bit and 512-bit output.
 */
typedef enum {
    PQC_PREHASH_SHA2_224     = 1,   /**< SHA-224; 28-byte digest. */
    PQC_PREHASH_SHA2_256     = 2,   /**< SHA-256; 32-byte digest. */
    PQC_PREHASH_SHA2_384     = 3,   /**< SHA-384; 48-byte digest. */
    PQC_PREHASH_SHA2_512     = 4,   /**< SHA-512; 64-byte digest. */
    PQC_PREHASH_SHA2_512_224 = 5,   /**< SHA-512/224; 28-byte digest. */
    PQC_PREHASH_SHA2_512_256 = 6,   /**< SHA-512/256; 32-byte digest. */
    PQC_PREHASH_SHA3_224     = 7,   /**< SHA3-224; 28-byte digest. */
    PQC_PREHASH_SHA3_256     = 8,   /**< SHA3-256; 32-byte digest. */
    PQC_PREHASH_SHA3_384     = 9,   /**< SHA3-384; 48-byte digest. */
    PQC_PREHASH_SHA3_512     = 10,  /**< SHA3-512; 64-byte digest. */
    PQC_PREHASH_SHAKE128     = 11,  /**< SHAKE128 with 256-bit (32-byte) output. */
    PQC_PREHASH_SHAKE256     = 12   /**< SHAKE256 with 512-bit (64-byte) output. */
} pqc_prehash_t;

/**
 * @brief Digest length of a pre-hash function, in bytes.
 * @param hash The hash function.
 * @return Its digest length, or 0 if @p hash is not a ::pqc_prehash_t
 *         value.
 */
PQC_API size_t pqc_prehash_digest_size(pqc_prehash_t hash);

/**
 * @brief Sign a message with HashML-DSA (FIPS 204 5.4) or HashSLH-DSA
 *        (FIPS 205 10.2).
 *
 * The signature is over PH(message), where PH is the given hash function,
 * rather than over the message itself:
 *
 * @verbatim
   M' = 0x01 || len(context) || context || OID(PH) || PH(message)
   @endverbatim
 *
 * ML-DSA-* and SLH-DSA-* keys sign both ways; a HashML-DSA signature is
 * not a valid ML-DSA signature of the same message and vice versa (the
 * leading byte is 0x00 for the pure versions). FIPS 204 and FIPS 205
 * recommend the pure versions (pqc_sig_sign_ctx()) unless the message has
 * to be hashed before it reaches the signer. Signing is hedged: it draws
 * randomness from the library RNG. To sign a digest computed elsewhere,
 * use pqc_sig_sign_digest().
 *
 * @param sig           The context (an ML-DSA-* or SLH-DSA-* algorithm).
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param message       The message (not NULL, even if empty); it is hashed
 *                      with @p hash.
 * @param message_len   Its length in bytes.
 * @param context       The context string; may be NULL if
 *                      @p context_len is 0.
 * @param context_len   Its length, 0 to 255 (the rules of
 *                      pqc_sig_sign_ctx()).
 * @param hash          The pre-hash function PH.
 * @param secret_key    The signer's secret key,
 *                      pqc_sig_secret_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL, the
 *         context is over 255 bytes, or @p context is NULL with a non-zero
 *         @p context_len; ::PQC_ERROR_NOT_SUPPORTED for an algorithm
 *         without pre-hash signing or a @p hash outside ::pqc_prehash_t;
 *         ::PQC_ERROR_RNG_FAILED if the random number generator failed;
 *         ::PQC_ERROR_INVALID_KEY, ::PQC_ERROR_ALLOC or
 *         ::PQC_ERROR_INTERNAL for other failures. If signing itself
 *         fails, the signature buffer is zeroed and @p signature_len set
 *         to 0.
 */
PQC_API pqc_status_t pqc_sig_sign_prehash(const PQC_SIG *sig,
                                           uint8_t *signature,
                                           size_t *signature_len,
                                           const uint8_t *message,
                                           size_t message_len,
                                           const uint8_t *context,
                                           size_t context_len,
                                           pqc_prehash_t hash,
                                           const uint8_t *secret_key);

/**
 * @brief Verify a HashML-DSA or HashSLH-DSA signature (see
 *        pqc_sig_sign_prehash()).
 *
 * The message is hashed with @p hash and the signature checked over
 * M' = 0x01 || len(context) || context || OID(PH) || PH(message). A pure
 * ML-DSA or SLH-DSA signature of the same message does not verify here,
 * nor does one made with a different hash function.
 *
 * @param sig           The context (an ML-DSA-* or SLH-DSA-* algorithm).
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @param context       The context string the signer used; may be NULL
 *                      if @p context_len is 0.
 * @param context_len   Its length.
 * @param hash          The pre-hash function the signer used.
 * @param signature     The signature.
 * @param signature_len Its length; 0 or anything longer than
 *                      pqc_sig_max_signature_size() is rejected.
 * @param public_key    The signer's public key.
 * @return ::PQC_OK if valid; ::PQC_ERROR_VERIFICATION_FAILED if not (also
 *         for a context over 255 bytes or a signature of the wrong
 *         length); ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL or
 *         @p context is NULL with a non-zero @p context_len;
 *         ::PQC_ERROR_NOT_SUPPORTED for an algorithm without pre-hash
 *         signing or a @p hash outside ::pqc_prehash_t. Treat every value
 *         other than ::PQC_OK as an invalid signature.
 */
PQC_API pqc_status_t pqc_sig_verify_prehash(const PQC_SIG *sig,
                                             const uint8_t *message,
                                             size_t message_len,
                                             const uint8_t *context,
                                             size_t context_len,
                                             pqc_prehash_t hash,
                                             const uint8_t *signature,
                                             size_t signature_len,
                                             const uint8_t *public_key);

/**
 * @brief Sign with HashML-DSA or HashSLH-DSA, given PH(message) computed
 *        by the caller.
 *
 * As pqc_sig_sign_prehash(), for a message hashed elsewhere or too large
 * to pass in one buffer. The signature is the same as
 * pqc_sig_sign_prehash() would make for the message (up to the signing
 * randomness) and verifies with pqc_sig_verify_prehash().
 *
 * @param sig           The context (an ML-DSA-* or SLH-DSA-* algorithm).
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param digest        PH(message), computed with @p hash.
 * @param digest_len    Its length; must be pqc_prehash_digest_size(hash).
 * @param context       The context string; may be NULL if
 *                      @p context_len is 0.
 * @param context_len   Its length, 0 to 255.
 * @param hash          The pre-hash function that produced @p digest.
 * @param secret_key    The signer's secret key,
 *                      pqc_sig_secret_key_size() bytes.
 * @return As pqc_sig_sign_prehash(), plus ::PQC_ERROR_INVALID_ARGUMENT if
 *         @p digest_len is not pqc_prehash_digest_size(hash). If signing
 *         itself fails, the signature buffer is zeroed and @p signature_len
 *         set to 0.
 */
PQC_API pqc_status_t pqc_sig_sign_digest(const PQC_SIG *sig,
                                          uint8_t *signature,
                                          size_t *signature_len,
                                          const uint8_t *digest,
                                          size_t digest_len,
                                          const uint8_t *context,
                                          size_t context_len,
                                          pqc_prehash_t hash,
                                          const uint8_t *secret_key);

/**
 * @brief Verify a HashML-DSA or HashSLH-DSA signature, given PH(message)
 *        computed by the caller (see pqc_sig_sign_digest()).
 *
 * @param sig           The context (an ML-DSA-* or SLH-DSA-* algorithm).
 * @param digest        PH(message), computed with @p hash.
 * @param digest_len    Its length; should be pqc_prehash_digest_size(hash).
 * @param context       The context string the signer used; may be NULL
 *                      if @p context_len is 0.
 * @param context_len   Its length.
 * @param hash          The pre-hash function the signer used.
 * @param signature     The signature.
 * @param signature_len Its length; 0 or anything longer than
 *                      pqc_sig_max_signature_size() is rejected.
 * @param public_key    The signer's public key.
 * @return As pqc_sig_verify_prehash(), plus
 *         ::PQC_ERROR_VERIFICATION_FAILED if @p digest_len is not
 *         pqc_prehash_digest_size(hash). Treat every value other than
 *         ::PQC_OK as an invalid signature.
 */
PQC_API pqc_status_t pqc_sig_verify_digest(const PQC_SIG *sig,
                                            const uint8_t *digest,
                                            size_t digest_len,
                                            const uint8_t *context,
                                            size_t context_len,
                                            pqc_prehash_t hash,
                                            const uint8_t *signature,
                                            size_t signature_len,
                                            const uint8_t *public_key);

/* -------------------------------------------------------------------------- */
/* ML-DSA external mu (FIPS 204 Algorithms 7 and 8, step 6 computed apart)     */
/* -------------------------------------------------------------------------- */

/** @brief Length of ML-DSA's message representative mu, in bytes. */
#define PQC_SIG_MU_BYTES 64

/**
 * @brief Compute ML-DSA's message representative mu (external mu).
 *
 * ML-DSA signs mu = H(H(pk) || M', 64), where M' is the formatted message
 * of pqc_sig_sign_ctx() (0x00 || len(ctx) || ctx || message). Computing mu
 * needs only the public key, so it can be done where the message is (for
 * example outside a hardware module) and only mu passed to the signer
 * (pqc_sig_sign_mu()). This computes mu for pure ML-DSA.
 *
 * @param sig         The context (an ML-DSA-* algorithm).
 * @param mu          Output: ::PQC_SIG_MU_BYTES bytes.
 * @param message     The message (not NULL, even if empty).
 * @param message_len Its length in bytes.
 * @param context     The context string; may be NULL if @p context_len
 *                    is 0.
 * @param context_len Its length, 0 to 255.
 * @param public_key  The signer's public key,
 *                    pqc_sig_public_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL, the
 *         context is over 255 bytes, or @p context is NULL with a non-zero
 *         @p context_len; ::PQC_ERROR_NOT_SUPPORTED for an algorithm other
 *         than ML-DSA-*.
 */
PQC_API pqc_status_t pqc_sig_compute_mu(const PQC_SIG *sig,
                                         uint8_t *mu,
                                         const uint8_t *message,
                                         size_t message_len,
                                         const uint8_t *context,
                                         size_t context_len,
                                         const uint8_t *public_key);

/**
 * @brief Sign a precomputed ML-DSA message representative mu.
 *
 * The signature is an ordinary ML-DSA signature that pqc_sig_verify_ctx()
 * accepts for the message and context mu was computed from
 * (pqc_sig_compute_mu()). Signing is hedged: it draws randomness from the
 * library RNG.
 *
 * The signer cannot check that mu was computed from its own public key:
 * that is the caller's responsibility, as FIPS 204 notes.
 *
 * @param sig           The context (an ML-DSA-* algorithm).
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes.
 * @param mu            The message representative.
 * @param mu_len        Its length; must be ::PQC_SIG_MU_BYTES.
 * @param secret_key    The signer's secret key,
 *                      pqc_sig_secret_key_size() bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL or
 *         @p mu_len is not ::PQC_SIG_MU_BYTES; ::PQC_ERROR_NOT_SUPPORTED
 *         for an algorithm other than ML-DSA-*; ::PQC_ERROR_RNG_FAILED if
 *         the random number generator failed; ::PQC_ERROR_INVALID_KEY,
 *         ::PQC_ERROR_ALLOC or ::PQC_ERROR_INTERNAL for other failures. If
 *         signing itself fails, the signature buffer is zeroed and
 *         @p signature_len set to 0.
 */
PQC_API pqc_status_t pqc_sig_sign_mu(const PQC_SIG *sig,
                                      uint8_t *signature,
                                      size_t *signature_len,
                                      const uint8_t *mu,
                                      size_t mu_len,
                                      const uint8_t *secret_key);

/**
 * @brief Verify an ML-DSA signature against a precomputed message
 *        representative mu (see pqc_sig_compute_mu()).
 *
 * @param sig           The context (an ML-DSA-* algorithm).
 * @param mu            The message representative.
 * @param mu_len        Its length; should be ::PQC_SIG_MU_BYTES.
 * @param signature     The signature.
 * @param signature_len Its length; 0 or anything longer than
 *                      pqc_sig_max_signature_size() is rejected.
 * @param public_key    The signer's public key,
 *                      pqc_sig_public_key_size() bytes.
 * @return ::PQC_OK if valid; ::PQC_ERROR_VERIFICATION_FAILED if not (also
 *         if @p mu_len is not ::PQC_SIG_MU_BYTES or the signature has the
 *         wrong length); ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_NOT_SUPPORTED for an algorithm other than ML-DSA-*.
 *         Treat every value other than ::PQC_OK as an invalid signature.
 */
PQC_API pqc_status_t pqc_sig_verify_mu(const PQC_SIG *sig,
                                        const uint8_t *mu,
                                        size_t mu_len,
                                        const uint8_t *signature,
                                        size_t signature_len,
                                        const uint8_t *public_key);

/* -------------------------------------------------------------------------- */
/* Stateful hash-based signatures (LMS, XMSS)                                  */
/*                                                                             */
/* LMS and XMSS secret keys hold a counter: the index of the next one-time    */
/* key. Every signature must use a fresh index. Signing two messages with the */
/* same index lets anyone forge signatures, so a stored secret key must never */
/* fall behind the signatures that have been released. Read                   */
/* docs/stateful-signatures.md before using either API below.                 */
/* -------------------------------------------------------------------------- */

/**
 * @brief Sign with a stateful scheme (LMS, XMSS), advancing the key.
 *
 * Each signature uses a one-time key; the index of the next one is part of
 * @p secret_key and is advanced in place. Reusing an index, for example by
 * restoring an old copy of the key from a backup or signing from two
 * copies at once, breaks the scheme's security. Store the updated key
 * durably, and know the write has completed, before releasing the
 * signature. Each of these reuses a one-time key:
 *   - the process crashes, or the write fails, after signing but before
 *     the advanced key is stored, and the old key is loaded again;
 *   - two processes, threads or machines sign with copies of one key;
 *   - a backup, snapshot or VM image holding an older key is restored.
 *
 * NIST SP 800-208 (Sections 8.1 and 9.1) requires the advanced index to
 * be in non-volatile storage before a signature is exported. This is
 * the low-level API; prefer pqc_sig_stateful_new(), which persists the
 * state through a callback before releasing any signature
 * (docs/stateful-signatures.md).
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

/**
 * @brief Number of signatures a stateful secret key can still produce.
 *
 * @param sig        The context (a stateful algorithm).
 * @param secret_key The secret key and state,
 *                   pqc_sig_secret_key_size() bytes.
 * @param remaining  Output: the number of unused indices. Set only on
 *                   success.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_NOT_SUPPORTED for a stateless algorithm;
 *         ::PQC_ERROR_INVALID_KEY if @p secret_key is not a key for this
 *         parameter set.
 */
PQC_API pqc_status_t pqc_sig_signatures_remaining(const PQC_SIG *sig,
                                                   const uint8_t *secret_key,
                                                   uint64_t *remaining);

/**
 * @brief Stateful signing context (opaque): reserve, persist, then sign.
 *
 * The context holds a copy of the secret key and a persist callback. It
 * hands out indices only from a reserved range, and a range counts as
 * reserved only once the callback has stored a secret key whose index is
 * past the end of that range and reported success. So whatever happens to
 * the process, the stored key is always ahead of every signature that has
 * been released, and loading it again can never reuse an index.
 *
 * Indices that were reserved but not used when the process stops are lost;
 * the reservation size trades those against the number of writes.
 *
 * A context is not thread-safe. Use one context per key, and at most one
 * process per stored key at a time (see docs/stateful-signatures.md).
 */
typedef struct pqc_sig_stateful_s PQC_SIG_STATEFUL;

/**
 * @brief Persist callback for a ::PQC_SIG_STATEFUL context.
 *
 * Must store @p secret_key (@p secret_key_len bytes) so that it survives a
 * crash or power loss, replacing the stored key atomically (write a
 * temporary file, flush it to disk, rename it over the old one, flush the
 * directory), and return 0 only once that has completed.
 *
 * The buffer is only valid during the call, holds secret material, and is
 * wiped afterwards. The callback must not call back into the context.
 *
 * @param user_data      The @p user_data given to pqc_sig_stateful_new(),
 *                       unchanged.
 * @param secret_key     The secret key to store, with its index advanced
 *                       past the range being reserved.
 * @param secret_key_len Its length, pqc_sig_secret_key_size() bytes.
 * @return 0 once the key is durably stored; any other value means the key
 *         may not be stored (the context then reports
 *         ::PQC_ERROR_STATE_PERSIST_FAILED).
 */
typedef int (*pqc_sig_persist_fn)(void *user_data,
                                  const uint8_t *secret_key,
                                  size_t secret_key_len);

/**
 * @brief Create a signing context for a stateful algorithm.
 *
 * Nothing is reserved yet: the first signature (or
 * pqc_sig_stateful_reserve()) calls the persist callback.
 *
 * @param ctx            Output: receives the new context, to be released
 *                       with pqc_sig_stateful_free(); set to NULL on error.
 * @param algorithm      A PQC_SIG_LMS_* or PQC_SIG_XMSS_* name.
 * @param secret_key     The key as last stored (as written by keygen, or
 *                       by the persist callback); it is copied.
 * @param secret_key_len Its length; must be pqc_sig_secret_key_size() for
 *                       the algorithm.
 * @param persist        The persist callback (required).
 * @param user_data      Passed to the callback unchanged; may be NULL.
 * @param reserve_batch  How many indices pqc_sig_stateful_sign() reserves
 *                       at a time when the current reservation is used up;
 *                       at least 1. 1 writes the key before every
 *                       signature.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT for a NULL pointer (other
 *         than @p user_data), a wrong @p secret_key_len or a zero
 *         @p reserve_batch; ::PQC_ERROR_NOT_SUPPORTED for an unknown,
 *         unavailable or stateless algorithm; ::PQC_ERROR_INVALID_KEY if
 *         @p secret_key is not a key for this parameter set;
 *         ::PQC_ERROR_ALLOC if memory allocation failed.
 */
PQC_API pqc_status_t pqc_sig_stateful_new(PQC_SIG_STATEFUL **ctx,
                                           const char *algorithm,
                                           const uint8_t *secret_key,
                                           size_t secret_key_len,
                                           pqc_sig_persist_fn persist,
                                           void *user_data,
                                           uint64_t reserve_batch);

/**
 * @brief Release a stateful signing context, wiping its copy of the secret
 *        key.
 *
 * Indices reserved but not used are lost (the stored key is already past
 * them).
 *
 * @param ctx The context, or NULL (no-op).
 */
PQC_API void pqc_sig_stateful_free(PQC_SIG_STATEFUL *ctx);

/**
 * @brief Make sure at least @p count signatures are reserved.
 *
 * Calls the persist callback if fewer are reserved, storing a key whose
 * index is @p count past the next one; does nothing if enough are already
 * reserved. Useful to pay for the write before a burst of signatures, or
 * to fail early.
 *
 * @param ctx   The context.
 * @param count The number of signatures to have reserved; at least 1.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if @p ctx is NULL or
 *         @p count is 0; ::PQC_ERROR_STATE_EXHAUSTED if fewer than
 *         @p count signatures remain (nothing is reserved);
 *         ::PQC_ERROR_STATE_PERSIST_FAILED if the callback failed (the
 *         reservation is unchanged, and calling again is safe);
 *         ::PQC_ERROR_INTERNAL if the key's index could not be updated.
 */
PQC_API pqc_status_t pqc_sig_stateful_reserve(PQC_SIG_STATEFUL *ctx,
                                               uint64_t count);

/**
 * @brief Sign a message with the next reserved index.
 *
 * If the reservation is used up, first reserves
 * min(reserve_batch, remaining) more through the persist callback. The
 * signature verifies with pqc_sig_verify() using pqc_sig_stateful_sig().
 *
 * @param ctx           The context.
 * @param signature     Output: pqc_sig_max_signature_size() bytes.
 * @param signature_len Output: the signature's length in bytes; set to 0
 *                      on any error after the arguments were checked.
 * @param message       The message (not NULL, even if empty).
 * @param message_len   Its length in bytes.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_STATE_EXHAUSTED once every index has been used;
 *         ::PQC_ERROR_STATE_PERSIST_FAILED if a reservation was needed and
 *         the callback failed. In both of these cases no signature is
 *         produced and no index is consumed. ::PQC_ERROR_INVALID_KEY,
 *         ::PQC_ERROR_ALLOC or ::PQC_ERROR_INTERNAL for other failures. If
 *         signing itself fails, the signature buffer is wiped and the
 *         index is still consumed, as part of a one-time signature may
 *         have been computed with it.
 * @par Thread safety
 * Not thread-safe: serialise calls per context.
 */
PQC_API pqc_status_t pqc_sig_stateful_sign(PQC_SIG_STATEFUL *ctx,
                                            uint8_t *signature,
                                            size_t *signature_len,
                                            const uint8_t *message,
                                            size_t message_len);

/**
 * @brief Signatures the key can still produce, reserved or not.
 * @param ctx The context.
 * @return The number of unused indices, or 0 if @p ctx is NULL.
 */
PQC_API uint64_t pqc_sig_stateful_remaining(const PQC_SIG_STATEFUL *ctx);

/**
 * @brief Signatures left in the current reservation (available without
 *        calling the persist callback).
 * @param ctx The context.
 * @return The number of reserved, unused indices, or 0 if @p ctx is NULL.
 */
PQC_API uint64_t pqc_sig_stateful_reserved(const PQC_SIG_STATEFUL *ctx);

/**
 * @brief The algorithm's ::PQC_SIG, for sizes and pqc_sig_verify().
 * @param ctx The context.
 * @return The signature context, owned by @p ctx and valid until
 *         pqc_sig_stateful_free(); NULL if @p ctx is NULL.
 */
PQC_API const PQC_SIG *pqc_sig_stateful_sig(const PQC_SIG_STATEFUL *ctx);

#ifdef __cplusplus
}
#endif

#endif /* PQC_SIG_H */
