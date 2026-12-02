/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA registration. The implementation is the SNOVA Round 2 reference
 * (ref/, see README.md), one translation unit per parameter set
 * (snova_24_5_4.c, snova_25_8_3.c, snova_28_17_3.c, from snova_level.inc).
 */

#include "pqc/common.h"
#include "core/sig/sig_internal.h"
#include "snova_params.h"

extern const pqc_sig_vtable_t pqc_snova_24_5_4_vtable;
extern const pqc_sig_vtable_t pqc_snova_25_8_3_vtable;
extern const pqc_sig_vtable_t pqc_snova_28_17_3_vtable;
void pqc_snova_24_5_4_init(void);
void pqc_snova_25_8_3_init(void);
void pqc_snova_28_17_3_init(void);

/* snova_params.h is what the tests see; it must match the reference. */
#define SNOVA_CHECK_SIZES(vt, pk, sk, sig)                                \
    ((vt).public_key_size == (pk) && (vt).secret_key_size == (sk) &&      \
     (vt).max_signature_size == (sig))

int pqc_sig_snova_register(void)
{
    int rc = 0;

    if (!SNOVA_CHECK_SIZES(pqc_snova_24_5_4_vtable,
                           PQC_SNOVA_24_5_4_PUBLICKEYBYTES,
                           PQC_SNOVA_24_5_4_SECRETKEYBYTES,
                           PQC_SNOVA_24_5_4_SIGBYTES) ||
        !SNOVA_CHECK_SIZES(pqc_snova_25_8_3_vtable,
                           PQC_SNOVA_25_8_3_PUBLICKEYBYTES,
                           PQC_SNOVA_25_8_3_SECRETKEYBYTES,
                           PQC_SNOVA_25_8_3_SIGBYTES) ||
        !SNOVA_CHECK_SIZES(pqc_snova_28_17_3_vtable,
                           PQC_SNOVA_28_17_3_PUBLICKEYBYTES,
                           PQC_SNOVA_28_17_3_SECRETKEYBYTES,
                           PQC_SNOVA_28_17_3_SIGBYTES))
        return -1;

    /* Fill the reference's tables before any thread can use them. */
    pqc_snova_24_5_4_init();
    pqc_snova_25_8_3_init();
    pqc_snova_28_17_3_init();

    rc |= pqc_sig_add_vtable(&pqc_snova_24_5_4_vtable);
    rc |= pqc_sig_add_vtable(&pqc_snova_25_8_3_vtable);
    rc |= pqc_sig_add_vtable(&pqc_snova_28_17_3_vtable);
    return rc;
}
