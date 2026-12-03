/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Standard key encodings: X.509 SubjectPublicKeyInfo and PKCS#8 /
 * OneAsymmetricKey (RFC 5958), DER, for
 *
 *   ML-KEM-512/768/1024   RFC 9935  OIDs 2.16.840.1.101.3.4.4.1-3
 *   ML-DSA-44/65/87       RFC 9881  OIDs 2.16.840.1.101.3.4.3.17-19
 *   SLH-DSA (pure, 12)    RFC 9909  OIDs 2.16.840.1.101.3.4.3.20-31
 *
 * These are the encodings OpenSSL 3.5+, Go, BoringSSL, Bouncy Castle and
 * others read and write, so keys can move between them and libpqc.
 *
 * Public keys: the subjectPublicKey BIT STRING holds the raw FIPS 203/204/
 * 205 public key; the AlgorithmIdentifier has no parameters.
 *
 * Private keys: for ML-KEM and ML-DSA the privateKey OCTET STRING holds
 * one of three CHOICEs (RFC 9935 section 6, RFC 9881 section 6):
 *
 *   seed         [0] IMPLICIT OCTET STRING: the 64-byte d || z (ML-KEM) or
 *                32-byte xi (ML-DSA). RECOMMENDED by both RFCs.
 *   expandedKey  OCTET STRING: the FIPS 203 decapsulation key / FIPS 204
 *                expanded secret key, as pqc_*_keygen() returns it.
 *   both         SEQUENCE { seed, expandedKey }.
 *
 * For SLH-DSA there is one form, the raw 4n-byte SK.seed || SK.prf ||
 * PK.seed || PK.root (RFC 9909 section 7); it is PQC_PRIVKEY_EXPANDED here.
 *
 * Decoding is strict DER: definite minimal lengths, no trailing data,
 * absent AlgorithmIdentifier parameters, a zero unused-bits octet in BIT
 * STRINGs, exact key lengths, and the CHOICE chosen by its tag (never by
 * length). Every private key is also checked for consistency before it is
 * returned or encoded:
 *
 *   - a seed is expanded, and must reproduce any expandedKey and
 *     publicKey given with it (RFC 9935 section 8, RFC 9881 section 8.2);
 *   - an ML-KEM expandedKey must pass the FIPS 203 section 7.3 hash check,
 *     its embedded ek the section 7.2 modulus check, and a pairwise
 *     consistency test (a K-PKE encryption to ek decrypts under dk);
 *   - an ML-DSA expandedKey must have s1, s2 in range and the t0 and tr
 *     that key generation gives (the public key is recomputed from it);
 *   - an SLH-DSA key's PK.root is recomputed from SK.seed and PK.seed
 *     (one key generation: milliseconds for the "f" sets, longer for "s");
 *   - an optional publicKey field must match the private key.
 *
 * An ML-KEM public key must pass the FIPS 203 section 7.2 modulus check.
 * Inconsistent keys are PQC_ERROR_INVALID_KEY; malformed DER and wrong
 * lengths are PQC_ERROR_INVALID_ARGUMENT; an OID not listed above, an
 * algorithm left out of this build, or a format the algorithm does not
 * have (a seed for SLH-DSA) is PQC_ERROR_NOT_SUPPORTED.
 *
 * Output buffers: each output is a pointer and a length pointer. If the
 * pointer is NULL the output is skipped, but its length pointer (if not
 * NULL) still receives the size it needs. Otherwise the length pointer
 * gives the buffer's capacity on input and the size written on output; a
 * buffer that is too small is PQC_ERROR_BUFFER_TOO_SMALL, with the size
 * needed stored. So a first call with NULL buffers sizes them.
 */

#ifndef PQC_ENCODING_H
#define PQC_ENCODING_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQC_PRIVKEY_SEED     = 1, /* seed [0] only                     */
    PQC_PRIVKEY_EXPANDED = 2, /* expandedKey only (SLH-DSA: the key) */
    PQC_PRIVKEY_BOTH     = 3, /* SEQUENCE { seed, expandedKey }     */
} pqc_privkey_format_t;

/*
 * The OID of an algorithm in dotted form (e.g. "2.16.840.1.101.3.4.4.2"
 * for "ML-KEM-768"), or NULL if this module has no encoding for it.
 */
PQC_API const char *pqc_algorithm_oid(const char *algorithm);

/*
 * Encode a public key as a DER SubjectPublicKeyInfo.
 *   algorithm:      e.g. "ML-DSA-65" (see pqc/algorithms.h)
 *   public_key:     pqc_*_public_key_size() bytes
 *   der, der_len:   output (see "Output buffers" above)
 */
PQC_API pqc_status_t pqc_spki_encode(const char *algorithm,
                                      const uint8_t *public_key,
                                      size_t public_key_len,
                                      uint8_t *der, size_t *der_len);

/*
 * Decode a DER SubjectPublicKeyInfo.
 *   algorithm:      receives the algorithm name (static storage), usable
 *                   with pqc_kem_new() / pqc_sig_new(); may be NULL
 *   public_key, public_key_len: output
 */
PQC_API pqc_status_t pqc_spki_decode(const uint8_t *der, size_t der_len,
                                      const char **algorithm,
                                      uint8_t *public_key,
                                      size_t *public_key_len);

/*
 * Encode a private key as a DER OneAsymmetricKey (PKCS#8).
 *   format:      which privateKey CHOICE to write
 *   seed:        the seed; needed for PQC_PRIVKEY_SEED and _BOTH, ignored
 *                for _EXPANDED (pass NULL, 0)
 *   secret_key:  the expanded key; needed for _EXPANDED and _BOTH, ignored
 *                for _SEED (pass NULL, 0)
 *   public_key:  optional (NULL, 0 to omit). If given, it is written in the
 *                publicKey [1] field (version v2) after checking it belongs
 *                to the private key.
 *   der, der_len: output
 *
 * The private key is checked as described above, so an inconsistent seed
 * and expanded key are never written.
 */
PQC_API pqc_status_t pqc_pkcs8_encode(const char *algorithm,
                                       pqc_privkey_format_t format,
                                       const uint8_t *seed, size_t seed_len,
                                       const uint8_t *secret_key,
                                       size_t secret_key_len,
                                       const uint8_t *public_key,
                                       size_t public_key_len,
                                       uint8_t *der, size_t *der_len);

/*
 * Decode a DER OneAsymmetricKey (PKCS#8), v1 or v2, in any of the formats.
 *   algorithm:   receives the algorithm name (static storage); may be NULL
 *   format:      receives the CHOICE found; may be NULL
 *   seed:        output; the seed if the encoding carried one, else
 *                *seed_len is set to 0
 *   secret_key:  output; the expanded secret key, derived from the seed if
 *                the encoding had only the seed
 *   public_key:  output; the public key, from the publicKey field if
 *                present, otherwise derived from the private key
 * Attributes ([0]) are accepted and ignored.
 */
PQC_API pqc_status_t pqc_pkcs8_decode(const uint8_t *der, size_t der_len,
                                       const char **algorithm,
                                       pqc_privkey_format_t *format,
                                       uint8_t *seed, size_t *seed_len,
                                       uint8_t *secret_key,
                                       size_t *secret_key_len,
                                       uint8_t *public_key,
                                       size_t *public_key_len);

#ifdef __cplusplus
}
#endif

#endif /* PQC_ENCODING_H */
