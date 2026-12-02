/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic McEliece registration. The implementation is the round-4
 * reference (ref/, see README.md), one translation unit per parameter set
 * (mceliece348864.c, mceliece460896.c, mceliece6688128.c,
 * mceliece6960119.c, mceliece8192128.c).
 */

#include "pqc/common.h"
#include "core/kem/kem_internal.h"

extern const pqc_kem_vtable_t pqc_mceliece348864_vtable;
extern const pqc_kem_vtable_t pqc_mceliece460896_vtable;
extern const pqc_kem_vtable_t pqc_mceliece6688128_vtable;
extern const pqc_kem_vtable_t pqc_mceliece6960119_vtable;
extern const pqc_kem_vtable_t pqc_mceliece8192128_vtable;

int pqc_kem_mceliece_register(void)
{
    int rc = 0;
    rc |= pqc_kem_add_vtable(&pqc_mceliece348864_vtable);
    rc |= pqc_kem_add_vtable(&pqc_mceliece460896_vtable);
    rc |= pqc_kem_add_vtable(&pqc_mceliece6688128_vtable);
    rc |= pqc_kem_add_vtable(&pqc_mceliece6960119_vtable);
    rc |= pqc_kem_add_vtable(&pqc_mceliece8192128_vtable);
    return rc;
}
