/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Unified Digital Signature API.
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

typedef struct pqc_sig_s PQC_SIG;

/* Create a new signature context for the specified algorithm */
PQC_API PQC_SIG *pqc_sig_new(const char *algorithm);

/* Free a signature context (zeroizes internal state) */
PQC_API void pqc_sig_free(PQC_SIG *sig);

/* -------------------------------------------------------------------------- */
/* Signature properties                                                        */
/* -------------------------------------------------------------------------- */

PQC_API const char *pqc_sig_algorithm(const PQC_SIG *sig);
PQC_API size_t pqc_sig_public_key_size(const PQC_SIG *sig);
PQC_API size_t pqc_sig_secret_key_size(const PQC_SIG *sig);
PQC_API size_t pqc_sig_max_signature_size(const PQC_SIG *sig);
PQC_API pqc_security_level_t pqc_sig_security_level(const PQC_SIG *sig);
PQC_API int pqc_sig_is_stateful(const PQC_SIG *sig);

/* -------------------------------------------------------------------------- */
/* Signature operations                                                        */
/* -------------------------------------------------------------------------- */

/*
 * Generate a keypair.
 *   public_key: buffer of pqc_sig_public_key_size() bytes (output)
 *   secret_key: buffer of pqc_sig_secret_key_size() bytes (output)
 */
PQC_API pqc_status_t pqc_sig_keygen(const PQC_SIG *sig,
                                     uint8_t *public_key,
                                     uint8_t *secret_key);

/*
 * Deterministic key generation from a seed.
 *
 *   ML-DSA:  the 32-byte seed xi of FIPS 204 (ML-DSA.KeyGen_internal);
 *            RFC 9881 calls it the "seed" private-key format.
 *   SLH-DSA: the 3n bytes SK.seed || SK.prf || PK.seed of FIPS 205
 *            (slh_keygen_internal); n = 16, 24 or 32.
 *
 * pqc_sig_keygen() is equivalent to drawing seed_size random bytes and
 * calling this function. pqc_sig_seed_size() returns the seed length, or 0
 * if the algorithm has no defined seed format, in which case
 * pqc_sig_keygen_from_seed() returns PQC_ERROR_NOT_SUPPORTED (always so
 * for the stateful schemes). A seed of the wrong length is
 * PQC_ERROR_INVALID_ARGUMENT. The seed is secret: whoever has it has the
 * private key. Nothing is drawn from the RNG.
 *
 *   public_key: buffer of pqc_sig_public_key_size() bytes (output)
 *   secret_key: buffer of pqc_sig_secret_key_size() bytes (output; the
 *               expanded secret key)
 */
PQC_API size_t pqc_sig_seed_size(const PQC_SIG *sig);

PQC_API pqc_status_t pqc_sig_keygen_from_seed(const PQC_SIG *sig,
                                               uint8_t *public_key,
                                               uint8_t *secret_key,
                                               const uint8_t *seed,
                                               size_t seed_len);

/*
 * Sign a message.
 *   signature:     buffer of pqc_sig_max_signature_size() bytes (output)
 *   signature_len: actual signature length (output)
 *   message:       the message to sign
 *   message_len:   length of the message
 *   secret_key:    the signer's secret key
 */
PQC_API pqc_status_t pqc_sig_sign(const PQC_SIG *sig,
                                   uint8_t *signature,
                                   size_t *signature_len,
                                   const uint8_t *message,
                                   size_t message_len,
                                   const uint8_t *secret_key);

/*
 * Verify a signature.
 *   message:       the message that was signed
 *   message_len:   length of the message
 *   signature:     the signature to verify
 *   signature_len: length of the signature
 *   public_key:    the signer's public key
 *
 * Returns PQC_OK if valid, PQC_ERROR_VERIFICATION_FAILED if invalid.
 */
PQC_API pqc_status_t pqc_sig_verify(const PQC_SIG *sig,
                                     const uint8_t *message,
                                     size_t message_len,
                                     const uint8_t *signature,
                                     size_t signature_len,
                                     const uint8_t *public_key);

/*
 * Sign / verify with a context string.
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
 */
PQC_API pqc_status_t pqc_sig_sign_ctx(const PQC_SIG *sig,
                                       uint8_t *signature,
                                       size_t *signature_len,
                                       const uint8_t *message,
                                       size_t message_len,
                                       const uint8_t *context,
                                       size_t context_len,
                                       const uint8_t *secret_key);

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

/*
 * The hash functions FIPS 204 and FIPS 205 approve for pre-hashing. The
 * signature binds the function's OID, so a signature made with one does
 * not verify with another. SHAKE128 and SHAKE256 are used with 256-bit
 * and 512-bit output.
 */
typedef enum {
    PQC_PREHASH_SHA2_224     = 1,
    PQC_PREHASH_SHA2_256     = 2,
    PQC_PREHASH_SHA2_384     = 3,
    PQC_PREHASH_SHA2_512     = 4,
    PQC_PREHASH_SHA2_512_224 = 5,
    PQC_PREHASH_SHA2_512_256 = 6,
    PQC_PREHASH_SHA3_224     = 7,
    PQC_PREHASH_SHA3_256     = 8,
    PQC_PREHASH_SHA3_384     = 9,
    PQC_PREHASH_SHA3_512     = 10,
    PQC_PREHASH_SHAKE128     = 11,
    PQC_PREHASH_SHAKE256     = 12
} pqc_prehash_t;

/* Digest length in bytes of a pre-hash function; 0 if it is not one. */
PQC_API size_t pqc_prehash_digest_size(pqc_prehash_t hash);

/*
 * Sign / verify a message with HashML-DSA or HashSLH-DSA: the signature
 * is over PH(message), where PH is the given hash function, rather than
 * over the message itself:
 *
 *   M' = 0x01 || len(context) || context || OID(PH) || PH(message)
 *
 * ML-DSA-* and SLH-DSA-* keys sign both ways; a HashML-DSA signature is
 * not a valid ML-DSA signature of the same message and vice versa (the
 * leading byte is 0x00 for the pure versions). FIPS 204 and FIPS 205
 * recommend the pure versions (pqc_sig_sign_ctx) unless the message has
 * to be hashed before it reaches the signer.
 *
 * Other algorithms return PQC_ERROR_NOT_SUPPORTED, as does a hash value
 * outside pqc_prehash_t. The context rules are those of pqc_sig_sign_ctx.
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

PQC_API pqc_status_t pqc_sig_verify_prehash(const PQC_SIG *sig,
                                             const uint8_t *message,
                                             size_t message_len,
                                             const uint8_t *context,
                                             size_t context_len,
                                             pqc_prehash_t hash,
                                             const uint8_t *signature,
                                             size_t signature_len,
                                             const uint8_t *public_key);

/*
 * As above, with PH(message) computed by the caller (for a message hashed
 * elsewhere, or too large to pass in one buffer). digest_len must be
 * pqc_prehash_digest_size(hash), else PQC_ERROR_INVALID_ARGUMENT when
 * signing and PQC_ERROR_VERIFICATION_FAILED when verifying.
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

/* Length of ML-DSA's message representative mu. */
#define PQC_SIG_MU_BYTES 64

/*
 * ML-DSA signs mu = H(H(pk) || M', 64), where M' is the formatted message
 * of pqc_sig_sign_ctx (0x00 || len(ctx) || ctx || message). Computing mu
 * needs only the public key, so it can be done where the message is (for
 * example outside a hardware module) and only mu passed to the signer.
 *
 * pqc_sig_compute_mu() computes mu for pure ML-DSA from the public key,
 * message and context. pqc_sig_sign_mu() / pqc_sig_verify_mu() sign and
 * verify given mu; the signature is an ordinary ML-DSA signature that
 * pqc_sig_verify_ctx() accepts for the same message and context. mu_len
 * must be PQC_SIG_MU_BYTES. Only the ML-DSA-* algorithms support these;
 * others return PQC_ERROR_NOT_SUPPORTED.
 *
 * The signer cannot check that mu was computed from its own public key:
 * that is the caller's responsibility, as FIPS 204 notes.
 */
PQC_API pqc_status_t pqc_sig_compute_mu(const PQC_SIG *sig,
                                         uint8_t *mu,
                                         const uint8_t *message,
                                         size_t message_len,
                                         const uint8_t *context,
                                         size_t context_len,
                                         const uint8_t *public_key);

PQC_API pqc_status_t pqc_sig_sign_mu(const PQC_SIG *sig,
                                      uint8_t *signature,
                                      size_t *signature_len,
                                      const uint8_t *mu,
                                      size_t mu_len,
                                      const uint8_t *secret_key);

PQC_API pqc_status_t pqc_sig_verify_mu(const PQC_SIG *sig,
                                        const uint8_t *mu,
                                        size_t mu_len,
                                        const uint8_t *signature,
                                        size_t signature_len,
                                        const uint8_t *public_key);

/*
 * Sign with stateful scheme (updates secret_key state).
 * Only valid for stateful algorithms (LMS, XMSS).
 * The secret_key is modified in-place to advance the state.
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
