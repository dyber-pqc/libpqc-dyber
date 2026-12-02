/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * LMS internal interface.
 */

#ifndef PQC_LMS_H
#define PQC_LMS_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "lms_params.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Utility: big-endian u32 read/write                                   */
/* ------------------------------------------------------------------ */

static inline void lms_store_u32(uint8_t *dst, uint32_t val) {
    dst[0] = (uint8_t)(val >> 24);
    dst[1] = (uint8_t)(val >> 16);
    dst[2] = (uint8_t)(val >> 8);
    dst[3] = (uint8_t)(val);
}

static inline uint32_t lms_load_u32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

/* ------------------------------------------------------------------ */
/* LM-OTS (lmots.c)                                                     */
/* ------------------------------------------------------------------ */

/*
 * seed is the LMS tree's SEED: leaf q's private key is
 * x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)
 * (RFC 8554 Appendix A).
 */
void lmots_keygen(uint8_t *pk, const uint8_t *I, uint32_t q,
                  const uint8_t *seed);
void lmots_sign(uint8_t *sig, const uint8_t *msg, size_t msglen,
                const uint8_t *I, uint32_t q, const uint8_t *seed);
/* Returns -1 if the signature's typecode is not pubtype (the public
 * key's LM-OTS typecode) or pubtype is unsupported, else 0. */
int  lmots_verify(const uint8_t *msg, size_t msglen,
                  const uint8_t *sig, const uint8_t *I, uint32_t q,
                  uint32_t pubtype, uint8_t *computed_pk);

/* ------------------------------------------------------------------ */
/* HSS multi-tree (hss.c)                                               */
/* ------------------------------------------------------------------ */

/*
 * Compute the Merkle root, and optionally the authentication path for
 * one leaf, from the real tree.  Returns 0 on success, -1 if the height
 * is not computable or on allocation failure.
 */
int hss_compute_root_and_path(uint8_t *root, uint8_t *auth_path,
                              const uint8_t *I, const uint8_t *seed,
                              int h, uint32_t target);

int hss_compute_root(uint8_t *root, const uint8_t *I,
                     const uint8_t *seed, int h);

/* ------------------------------------------------------------------ */
/* LMS verification for an explicit height (lms.c)                      */
/* ------------------------------------------------------------------ */

/*
 * RFC 8554 Algorithm 6 for a tree of height h whose public key must carry
 * LMS typecode expected_lms_type and LM-OTS typecode LMOTS_SHA256_N32_W8.
 * The registered parameter sets call it with their own height; the
 * RFC 8554 known-answer test calls it with h = 5.
 */
/*
 * Stateful signing for a tree of height h whose secret key must carry LMS
 * typecode expected_lms_type; advances q in sk. The registered parameter
 * sets call it with their own height; the RFC 8554 known-answer test
 * calls it with h = 5.
 */
pqc_status_t lms_sign_stateful_impl(uint8_t *sig, size_t *siglen,
                                    const uint8_t *msg, size_t msglen,
                                    uint8_t *sk, int h,
                                    uint32_t expected_lms_type);

pqc_status_t lms_verify_impl(const uint8_t *msg, size_t msglen,
                             const uint8_t *sig, size_t siglen,
                             const uint8_t *pk, int h,
                             uint32_t expected_lms_type);

#ifdef __cplusplus
}
#endif

#endif /* PQC_LMS_H */
