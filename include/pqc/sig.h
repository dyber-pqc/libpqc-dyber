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
/* Stateful hash-based signatures (LMS, XMSS)                                  */
/*                                                                             */
/* LMS and XMSS secret keys hold a counter: the index of the next one-time    */
/* key. Every signature must use a fresh index. Signing two messages with the */
/* same index lets anyone forge signatures, so a stored secret key must never */
/* fall behind the signatures that have been released. Read                   */
/* docs/stateful-signatures.md before using either API below.                 */
/* -------------------------------------------------------------------------- */

/*
 * LOW-LEVEL API. Prefer PQC_SIG_STATEFUL (below), which enforces the
 * ordering this function leaves to the caller.
 *
 * Signs with the index stored in secret_key, then advances that index in
 * place. Only valid for stateful algorithms (LMS, XMSS); returns
 * PQC_ERROR_STATE_EXHAUSTED once every index has been used.
 *
 * The caller must write the updated secret_key to durable storage, and
 * know that the write has completed, BEFORE it releases the signature.
 * Each of the following reuses a one-time key and breaks the scheme:
 *   - the process crashes, or the write fails, after signing but before
 *     the advanced key is stored, and the old key is loaded again;
 *   - two processes, threads or machines sign with copies of one key;
 *   - a backup, snapshot or VM image holding an older key is restored.
 * NIST SP 800-208 Sections 8.1 and 9.1 require the advanced index to be in
 * non-volatile storage before a signature is exported.
 */
PQC_API pqc_status_t pqc_sig_sign_stateful(const PQC_SIG *sig,
                                            uint8_t *signature,
                                            size_t *signature_len,
                                            const uint8_t *message,
                                            size_t message_len,
                                            uint8_t *secret_key);

/*
 * Number of signatures a stateful secret key can still produce.
 *   remaining: set to the number of unused indices (output)
 *
 * Returns PQC_ERROR_NOT_SUPPORTED for a stateless algorithm and
 * PQC_ERROR_INVALID_KEY if secret_key is not a key for this parameter set.
 */
PQC_API pqc_status_t pqc_sig_signatures_remaining(const PQC_SIG *sig,
                                                   const uint8_t *secret_key,
                                                   uint64_t *remaining);

/*
 * Stateful signing context: reserve, persist, then sign.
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

/*
 * Persist callback. Must store secret_key (secret_key_len bytes) so that
 * it survives a crash or power loss, replacing the stored key atomically
 * (write a temporary file, flush it to disk, rename it over the old one,
 * flush the directory), and return 0 only once that has completed. Any
 * other return value means the key may not be stored.
 *
 * The buffer is only valid during the call, holds secret material, and is
 * wiped afterwards. The callback must not call back into the context.
 */
typedef int (*pqc_sig_persist_fn)(void *user_data,
                                  const uint8_t *secret_key,
                                  size_t secret_key_len);

/*
 * Create a context for a stateful algorithm.
 *   ctx:            receives the new context (output)
 *   algorithm:      PQC_SIG_LMS_* or PQC_SIG_XMSS_*
 *   secret_key:     the key as last stored (as written by keygen, or by
 *                   the persist callback); it is copied
 *   secret_key_len: must be pqc_sig_secret_key_size() for the algorithm
 *   persist:        the persist callback (required)
 *   user_data:      passed to the callback unchanged
 *   reserve_batch:  how many indices pqc_sig_stateful_sign() reserves at a
 *                   time when the current reservation is used up; at
 *                   least 1. 1 writes the key before every signature.
 *
 * Nothing is reserved yet: the first signature calls the callback.
 * Returns PQC_ERROR_NOT_SUPPORTED for an unknown or stateless algorithm,
 * PQC_ERROR_INVALID_KEY if secret_key is not a key for this parameter
 * set, PQC_ERROR_INVALID_ARGUMENT for a NULL pointer, a wrong length or
 * a zero reserve_batch.
 */
PQC_API pqc_status_t pqc_sig_stateful_new(PQC_SIG_STATEFUL **ctx,
                                           const char *algorithm,
                                           const uint8_t *secret_key,
                                           size_t secret_key_len,
                                           pqc_sig_persist_fn persist,
                                           void *user_data,
                                           uint64_t reserve_batch);

/* Free a context, wiping its copy of the secret key. NULL is ignored. */
PQC_API void pqc_sig_stateful_free(PQC_SIG_STATEFUL *ctx);

/*
 * Make sure at least count signatures are reserved, calling the persist
 * callback if fewer are. Useful to pay for the write before a burst of
 * signatures, or to fail early.
 *
 * Returns PQC_ERROR_STATE_EXHAUSTED if fewer than count signatures remain
 * (nothing is reserved), PQC_ERROR_STATE_PERSIST_FAILED if the callback
 * failed (the reservation is unchanged, and calling again is safe).
 */
PQC_API pqc_status_t pqc_sig_stateful_reserve(PQC_SIG_STATEFUL *ctx,
                                               uint64_t count);

/*
 * Sign a message with the next reserved index. If the reservation is used
 * up, first reserves min(reserve_batch, remaining) more through the
 * persist callback.
 *   signature: buffer of pqc_sig_max_signature_size() bytes (output)
 *
 * Returns PQC_ERROR_STATE_EXHAUSTED once every index has been used, and
 * PQC_ERROR_STATE_PERSIST_FAILED if a reservation was needed and the
 * callback failed. In both cases no signature is produced and no index is
 * consumed. If signing itself fails, the signature buffer is wiped and
 * the index is still consumed, as part of a one-time signature may have
 * been computed with it.
 */
PQC_API pqc_status_t pqc_sig_stateful_sign(PQC_SIG_STATEFUL *ctx,
                                            uint8_t *signature,
                                            size_t *signature_len,
                                            const uint8_t *message,
                                            size_t message_len);

/* Signatures the key can still produce, reserved or not. 0 if ctx is NULL. */
PQC_API uint64_t pqc_sig_stateful_remaining(const PQC_SIG_STATEFUL *ctx);

/* Signatures left in the current reservation (available without calling
 * the persist callback). 0 if ctx is NULL. */
PQC_API uint64_t pqc_sig_stateful_reserved(const PQC_SIG_STATEFUL *ctx);

/* The algorithm's PQC_SIG, for sizes and pqc_sig_verify(). Owned by the
 * context; valid until pqc_sig_stateful_free(). */
PQC_API const PQC_SIG *pqc_sig_stateful_sig(const PQC_SIG_STATEFUL *ctx);

#ifdef __cplusplus
}
#endif

#endif /* PQC_SIG_H */
