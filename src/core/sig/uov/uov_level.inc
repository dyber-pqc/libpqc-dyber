/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One UOV parameter set: the vendored round-2 reference implementation
 * (ref/, pqov tag round2, classic variant) compiled as a single
 * translation unit. The reference prefixes its external symbols by
 * parameter set (PQOV_NAMESPACE in ref/params.h, plus ref/namespace.h for
 * the AES), so all three sets link into one library. The including file
 * defines the reference's parameter macro (_OV16_160_64, _OV256_184_72
 * or _OV256_244_96) and UOV_VTABLE_NAME / UOV_SECURITY_LEVEL.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "core/sig/sig_internal.h"

#define _OV_CLASSIC

#include "ref/namespace.h"

#include "ref/aes128_4r_ffs.c"
#include "ref/utils_prng.c"
#include "ref/blas_matrix_ref.c"
#include "ref/blas_matrix.c"
#include "ref/parallel_matrix_op.c"
#include "ref/ov_publicmap.c"
#include "ref/ov_keypair_computation.c"
#include "ref/ov_keypair.c"
#include "ref/ov.c"
#include "ref/sign.c"

/* The reference returns -2 when the RNG fails (see ref/sign.c, ref/ov.c). */
static pqc_status_t uov_status(int r)
{
    if (r == 0) return PQC_OK;
    return r == -2 ? PQC_ERROR_RNG_FAILED : PQC_ERROR_INTERNAL;
}

static pqc_status_t uov_level_keygen(uint8_t *pk, uint8_t *sk)
{
    return uov_status(crypto_sign_keypair(pk, sk));
}

static pqc_status_t uov_level_sign(uint8_t *sig, size_t *siglen,
                                   const uint8_t *msg, size_t msglen,
                                   const uint8_t *sk)
{
    unsigned long long len = 0;
    int r = crypto_sign_signature(sig, &len, msg, msglen, sk);
    if (r != 0) {
        pqc_memzero(sig, CRYPTO_BYTES);
        *siglen = 0;
        return uov_status(r);
    }
    *siglen = (size_t)len;
    return PQC_OK;
}

static pqc_status_t uov_level_verify(const uint8_t *msg, size_t msglen,
                                     const uint8_t *sig, size_t siglen,
                                     const uint8_t *pk)
{
    /* crypto_sign_verify() rejects any length but CRYPTO_BYTES. */
    return crypto_sign_verify(sig, siglen, msg, msglen, pk) == 0
               ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

const pqc_sig_vtable_t PQOV_NAMESPACE(vtable) = {
    .algorithm_name     = UOV_VTABLE_NAME,
    .security_level     = UOV_SECURITY_LEVEL,
    .nist_standard      = "UOV round 2 (NIST additional signatures)",
    .is_stateful        = 0,
    .public_key_size    = CRYPTO_PUBLICKEYBYTES,
    .secret_key_size    = CRYPTO_SECRETKEYBYTES,
    .max_signature_size = CRYPTO_BYTES,
    .keygen             = uov_level_keygen,
    .sign               = uov_level_sign,
    .verify             = uov_level_verify,
    .sign_stateful      = NULL,
};
