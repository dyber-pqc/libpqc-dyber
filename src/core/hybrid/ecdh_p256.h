/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ECDH over NIST P-256.
 */

#ifndef PQC_ECDH_P256_H
#define PQC_ECDH_P256_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ECDH_P256_PUBLIC_KEY_BYTES  65  /* 04 || X(32) || Y(32) */
#define ECDH_P256_SECRET_KEY_BYTES 32
#define ECDH_P256_SHARED_SECRET_BYTES 32

/**
 * Generate an ECDH-P256 keypair.
 * sk is 32 random bytes (scalar).
 * pk is the uncompressed point (65 bytes: 04 || x || y).
 * Returns 0 on success.
 */
int ecdh_p256_keygen(uint8_t pk[65], uint8_t sk[32]);

/**
 * Compute the ECDH shared secret.
 * ss = SHA-256(x-coordinate of sk * pk).
 * Returns 0 on success.
 */
int ecdh_p256_shared_secret(uint8_t ss[32], const uint8_t pk[65],
                             const uint8_t sk[32]);

/**
 * Compute the raw ECDH shared secret: the 32-byte big-endian x-coordinate
 * of sk * pk (SP 800-56A Z; the TLS 1.3 ECDHE shared secret, RFC 8446
 * section 7.4.2). pk must be an uncompressed point on the curve and sk in
 * [1, n-1]. Returns 0 on success, -1 otherwise (ss is then not written).
 */
int ecdh_p256_shared_secret_x(uint8_t ss[32], const uint8_t pk[65],
                              const uint8_t sk[32]);

/**
 * pk = sk * G, uncompressed (04 || X || Y). Returns -1 if sk is not in
 * [1, n-1].
 */
int ecdh_p256_public_key(uint8_t pk[65], const uint8_t sk[32]);

#ifdef __cplusplus
}
#endif

#endif /* PQC_ECDH_P256_H */
