/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One CROSS parameter set: the vendored reference implementation (ref/,
 * CROSS v2.2) compiled as a single translation unit, with every external
 * symbol prefixed per parameter set (ref/namespace.h) so all six link
 * into one library. The including file defines the reference's selection
 * macros (CATEGORY_1/3/5, RSDP, SPEED or SIG_SIZE, and NO_TREES with
 * SPEED, as the reference's KAT build does), CROSS_PARAMSET (the symbol
 * prefix), CROSS_VTABLE_NAME (the algorithm name it registers) and
 * CROSS_SECURITY_LEVEL.
 */

/*
 * Every header from outside ref/ comes first: ref/parameters.h defines
 * one-letter macros (N, K, T, W, P, Z) that must not reach them.
 */
#include <assert.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/sig/sig_internal.h"
#include "core/common/mem_internal.h"
#include "core/common/hash/sha3.h"

#include "ref/namespace.h"

#include "ref/csprng_hash.c"
#include "ref/pack_unpack.c"
/* seedtree.c and merkle.c each have a static label_leaves(). */
#define label_leaves seedtree_label_leaves
#include "ref/seedtree.c"
#undef label_leaves
#include "ref/merkle.c"
#include "ref/CROSS.c"

static pqc_status_t cross_level_keygen(uint8_t *pk, uint8_t *sk)
{
    return CROSS_keygen((sk_t *)sk, (pk_t *)pk) == 0 ? PQC_OK
                                                     : PQC_ERROR_RNG_FAILED;
}

static pqc_status_t cross_level_sign(uint8_t *sig, size_t *siglen,
                                     const uint8_t *msg, size_t msglen,
                                     const uint8_t *sk)
{
    int rc = CROSS_sign((const sk_t *)sk, (const char *)msg,
                        (uint64_t)msglen, (CROSS_sig_t *)sig);
    if (rc != 0) {
        *siglen = 0;
        return rc == -1 ? PQC_ERROR_ALLOC : PQC_ERROR_RNG_FAILED;
    }
    *siglen = sizeof(CROSS_sig_t);
    return PQC_OK;
}

static pqc_status_t cross_level_verify(const uint8_t *msg, size_t msglen,
                                       const uint8_t *sig, size_t siglen,
                                       const uint8_t *pk)
{
    int ok;

    /* A CROSS signature has exactly one length. */
    if (siglen != sizeof(CROSS_sig_t))
        return PQC_ERROR_VERIFICATION_FAILED;
    ok = CROSS_verify((const pk_t *)pk, (const char *)msg, (uint64_t)msglen,
                      (const CROSS_sig_t *)sig);
    if (ok < 0)
        return PQC_ERROR_ALLOC;
    return ok == 1 ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

const pqc_sig_vtable_t CROSS_NS(vtable) = {
    .algorithm_name     = CROSS_VTABLE_NAME,
    .security_level     = CROSS_SECURITY_LEVEL,
    .nist_standard      = "CROSS v2.2 (NIST additional signatures, round 2)",
    .is_stateful        = 0,
    .public_key_size    = sizeof(pk_t),
    .secret_key_size    = sizeof(sk_t),
    .max_signature_size = sizeof(CROSS_sig_t),
    .keygen             = cross_level_keygen,
    .sign               = cross_level_sign,
    .verify             = cross_level_verify,
    .sign_stateful      = NULL,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(CROSS_STACK_KIB),
};
