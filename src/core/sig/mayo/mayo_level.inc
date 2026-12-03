/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One MAYO parameter set: the vendored MAYO-C code (ref/, tag round2)
 * compiled as a single translation unit with the parameters fixed at
 * compile time (MAYO_VARIANT), and every external symbol prefixed by
 * parameter set (ref/namespace.h, and MAYO_NAMESPACE in ref/mayo.h) so
 * all four link into one library. The including file defines MAYO_LEVEL
 * (1, 2, 3 or 5), MAYO_VARIANT (MAYO_1, ...), MAYO_VTABLE_NAME, the
 * algorithm name it registers, and MAYO_SECURITY_LEVEL.
 *
 * This is upstream's portable C code (src/generic): no AVX2 or NEON.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "core/sig/sig_internal.h"

/*
 * MAYO_BUILD_TYPE_OPT only names the symbols (pqmayo_MAYO_<n>_opt_...).
 * HAVE_STACKEFFICIENT selects upstream's lower-stack loop order for P*S
 * in verification (one column of S at a time: 177 KB of accumulators for
 * MAYO-5 instead of 2.1 MB); the result is the same.
 */
#define MAYO_BUILD_TYPE_OPT
#define HAVE_STACKEFFICIENT

#include "ref/namespace.h"

#include "ref/mem.c"
#include "ref/aes_c.c"
#include "ref/arithmetic.c"
#include "ref/mayo.c"

static pqc_status_t mayo_level_keygen(uint8_t *pk, uint8_t *sk)
{
    /* Fails only if the RNG or an allocation fails. */
    return mayo_keypair(NULL, pk, sk) == MAYO_OK ? PQC_OK : PQC_ERROR;
}

static pqc_status_t mayo_level_sign(uint8_t *sig, size_t *siglen,
                                    const uint8_t *msg, size_t msglen,
                                    const uint8_t *sk)
{
    if (mayo_sign_signature(NULL, sig, siglen, msg, msglen, sk) != MAYO_OK) {
        /* RNG or allocation failure, or no solution in 256 attempts. */
        pqc_memzero(sig, SIG_BYTES_MAX);
        *siglen = 0;
        return PQC_ERROR;
    }
    return PQC_OK;
}

static pqc_status_t mayo_level_verify(const uint8_t *msg, size_t msglen,
                                      const uint8_t *sig, size_t siglen,
                                      const uint8_t *pk)
{
    /* Signatures have one length: s (n*k nibbles) followed by the salt. */
    if (siglen != SIG_BYTES_MAX)
        return PQC_ERROR_VERIFICATION_FAILED;
    return mayo_verify(NULL, msg, msglen, sig, pk) == MAYO_OK
               ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

const pqc_sig_vtable_t MAYO_NS(vtable) = {
    .algorithm_name     = MAYO_VTABLE_NAME,
    .security_level     = MAYO_SECURITY_LEVEL,
    .nist_standard      = "MAYO (NIST additional signatures, round 2)",
    .is_stateful        = 0,
    .public_key_size    = CPK_BYTES_MAX,
    .secret_key_size    = CSK_BYTES_MAX,
    .max_signature_size = SIG_BYTES_MAX,
    .keygen             = mayo_level_keygen,
    .sign               = mayo_level_sign,
    .verify             = mayo_level_verify,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(MAYO_STACK_KIB),
};
