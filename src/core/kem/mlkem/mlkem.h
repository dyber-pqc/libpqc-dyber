/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ML-KEM (FIPS 203) - Module-Lattice-Based Key-Encapsulation Mechanism.
 *
 * Public interface for ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
 */

#ifndef PQC_MLKEM_H
#define PQC_MLKEM_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "core/kem/mlkem/mlkem_params.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/*  ML-KEM.KeyGen (Algorithm 16 in FIPS 203)                            */
/* ------------------------------------------------------------------ */

/**
 * Generate an ML-KEM keypair.
 *
 * @param params  One of &PQC_MLKEM_512, &PQC_MLKEM_768, &PQC_MLKEM_1024.
 * @param pk      Output: public key  (params->pk_bytes bytes).
 * @param sk      Output: secret key  (params->sk_bytes bytes).
 *
 * @return PQC_OK on success, or a negative error code.
 *
 * The secret key layout is:
 *   sk_pke || pk || H(pk) || z
 * where z is used for implicit rejection in decapsulation.
 */
pqc_status_t pqc_mlkem_keygen(const pqc_mlkem_params_t *params,
                               uint8_t *pk,
                               uint8_t *sk);

/**
 * ML-KEM.KeyGen_internal(d, z) (Algorithm 16): the key pair for a given
 * 64-byte seed d || z (FIPS 203 section 7.1; RFC 9935 "seed" private key).
 * Draws nothing from the RNG. seed may overlap pk or sk.
 */
pqc_status_t pqc_mlkem_keygen_internal(const pqc_mlkem_params_t *params,
                                        uint8_t *pk,
                                        uint8_t *sk,
                                        const uint8_t *seed);

/**
 * FIPS 203 input checks. pqc_mlkem_check_ek() is the modulus check on an
 * encapsulation key (section 7.2); pqc_mlkem_check_dk() is the hash check
 * on a decapsulation key (section 7.3) plus the modulus check on the ek
 * embedded in it. Both return 1 if the key passes, 0 if not.
 */
int pqc_mlkem_check_ek(const pqc_mlkem_params_t *params, const uint8_t *pk);
int pqc_mlkem_check_dk(const pqc_mlkem_params_t *params, const uint8_t *sk);

/**
 * Pairwise consistency test on a decapsulation key: a K-PKE encryption to
 * its ek must decrypt correctly under its dk_pke. Returns 1 if it does.
 */
int pqc_mlkem_pct(const pqc_mlkem_params_t *params, const uint8_t *sk);

/* ------------------------------------------------------------------ */
/*  ML-KEM.Encaps (Algorithm 17 in FIPS 203)                            */
/* ------------------------------------------------------------------ */

/**
 * Encapsulate: produce a ciphertext and shared secret from a public key.
 *
 * @param params  Parameter set.
 * @param ct      Output: ciphertext   (params->ct_bytes bytes).
 * @param ss      Output: shared secret (params->ss_bytes = 32 bytes).
 * @param pk      Input:  public key.
 *
 * @return PQC_OK on success, PQC_ERROR_INVALID_KEY if pk fails the
 *         FIPS 203 section 7.2 modulus check, PQC_ERROR_RNG_FAILED.
 */
pqc_status_t pqc_mlkem_encaps(const pqc_mlkem_params_t *params,
                               uint8_t *ct,
                               uint8_t *ss,
                               const uint8_t *pk);

/* ------------------------------------------------------------------ */
/*  ML-KEM.Decaps (Algorithm 18 in FIPS 203)                            */
/* ------------------------------------------------------------------ */

/**
 * Decapsulate: recover a shared secret from a ciphertext and secret key.
 *
 * Uses the Fujisaki-Okamoto transform with implicit rejection:
 * if the ciphertext does not match re-encryption, the output is
 * a pseudorandom value derived from z and the ciphertext, so that
 * the caller cannot distinguish failure from success (IND-CCA2).
 *
 * @param params  Parameter set.
 * @param ss      Output: shared secret (params->ss_bytes = 32 bytes).
 * @param ct      Input:  ciphertext.
 * @param sk      Input:  secret key.
 *
 * @return PQC_OK for every ciphertext (implicit rejection, no observable
 *         failure); PQC_ERROR_INVALID_KEY if sk fails the FIPS 203
 *         section 7.3 hash check, which does not depend on ct.
 */
pqc_status_t pqc_mlkem_decaps(const pqc_mlkem_params_t *params,
                               uint8_t *ss,
                               const uint8_t *ct,
                               const uint8_t *sk);

/* ------------------------------------------------------------------ */
/*  Deterministic entry points (internal to the library)                */
/* ------------------------------------------------------------------ */

/*
 * These take the randomness as an argument instead of drawing it from the
 * library RNG. They are what an API for keys stored as seeds, or a test
 * with known-answer randomness, should call; pqc_mlkem_keygen and
 * pqc_mlkem_encaps are exactly these with the bytes drawn by
 * pqc_randombytes() in one call. The randomness must be secret and
 * uniformly random: the security of ML-KEM depends on it.
 */

/**
 * ML-KEM.KeyGen_internal(d, z) (FIPS 203 Algorithm 16).
 *
 * @param coins  d || z, 64 bytes. FIPS 203 permits storing a decapsulation
 *               key as this seed: the same 64 bytes always give the same
 *               (ek, dk).
 *
 * @return PQC_OK, or PQC_ERROR_INVALID_ARGUMENT for a NULL pointer or an
 *         unknown parameter set.
 */
pqc_status_t pqc_mlkem_keygen_derand(const pqc_mlkem_params_t *params,
                                      uint8_t *pk,
                                      uint8_t *sk,
                                      const uint8_t coins[2 * PQC_MLKEM_SYMBYTES]);

/**
 * ML-KEM.Encaps_internal(ek, m) (FIPS 203 Algorithm 17), preceded by the
 * section 7.2 modulus check on ek, as pqc_mlkem_encaps.
 *
 * @param coins  m, 32 bytes.
 *
 * @return PQC_OK, PQC_ERROR_INVALID_KEY if ek fails the modulus check, or
 *         PQC_ERROR_INVALID_ARGUMENT.
 */
pqc_status_t pqc_mlkem_encaps_derand(const pqc_mlkem_params_t *params,
                                      uint8_t *ct,
                                      uint8_t *ss,
                                      const uint8_t *pk,
                                      const uint8_t coins[PQC_MLKEM_SYMBYTES]);

#ifdef __cplusplus
}
#endif

#endif /* PQC_MLKEM_H */
