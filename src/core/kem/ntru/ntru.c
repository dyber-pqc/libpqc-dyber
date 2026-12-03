/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU registration. The implementation is the NTRU round 3 reference
 * (ref/, see README.md), one translation unit per parameter set
 * (ntruhps2048509.c, ntruhps2048677.c, ntruhps4096821.c, ntruhrss701.c).
 */

#include "pqc/common.h"
#include "core/kem/kem_internal.h"

extern const pqc_kem_vtable_t pqc_ntruhps2048509_vtable;
extern const pqc_kem_vtable_t pqc_ntruhps2048677_vtable;
extern const pqc_kem_vtable_t pqc_ntruhps4096821_vtable;
extern const pqc_kem_vtable_t pqc_ntruhrss701_vtable;

int pqc_kem_ntru_register(void)
{
    int rc = 0;
    rc |= pqc_kem_add_vtable(&pqc_ntruhps2048509_vtable);
    rc |= pqc_kem_add_vtable(&pqc_ntruhps2048677_vtable);
    rc |= pqc_kem_add_vtable(&pqc_ntruhps4096821_vtable);
    rc |= pqc_kem_add_vtable(&pqc_ntruhrss701_vtable);
    return rc;
}
