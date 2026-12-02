/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Streamlined NTRU Prime registration. The implementation is the NTRU
 * Prime team's reference from the NIST round-3 submission (ref/, see
 * README.md), one translation unit per parameter set (sntrup761.c,
 * sntrup857.c, sntrup953.c, sntrup1013.c, sntrup1277.c).
 */

#include "pqc/common.h"
#include "core/kem/kem_internal.h"

extern const pqc_kem_vtable_t pqc_sntrup761_vtable;
extern const pqc_kem_vtable_t pqc_sntrup857_vtable;
extern const pqc_kem_vtable_t pqc_sntrup953_vtable;
extern const pqc_kem_vtable_t pqc_sntrup1013_vtable;
extern const pqc_kem_vtable_t pqc_sntrup1277_vtable;

int pqc_kem_ntruprime_register(void)
{
    int rc = 0;
    rc |= pqc_kem_add_vtable(&pqc_sntrup761_vtable);
    rc |= pqc_kem_add_vtable(&pqc_sntrup857_vtable);
    rc |= pqc_kem_add_vtable(&pqc_sntrup953_vtable);
    rc |= pqc_kem_add_vtable(&pqc_sntrup1013_vtable);
    rc |= pqc_kem_add_vtable(&pqc_sntrup1277_vtable);
    return rc;
}
