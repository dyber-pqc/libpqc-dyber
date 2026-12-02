/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FrodoKEM registration. The implementation is the FrodoKEM team's
 * reference code (ref/, release v1.0, eFrodoKEM = the NIST round 3
 * FrodoKEM; see README.md), one translation unit per parameter set
 * (frodo640aes.c ... frodo1344shake.c).
 */

#include "pqc/common.h"
#include "core/kem/kem_internal.h"

extern const pqc_kem_vtable_t pqc_frodo640aes_vtable;
extern const pqc_kem_vtable_t pqc_frodo640shake_vtable;
extern const pqc_kem_vtable_t pqc_frodo976aes_vtable;
extern const pqc_kem_vtable_t pqc_frodo976shake_vtable;
extern const pqc_kem_vtable_t pqc_frodo1344aes_vtable;
extern const pqc_kem_vtable_t pqc_frodo1344shake_vtable;

int pqc_kem_frodo_register(void)
{
    int rc = 0;
    rc |= pqc_kem_add_vtable(&pqc_frodo640aes_vtable);
    rc |= pqc_kem_add_vtable(&pqc_frodo640shake_vtable);
    rc |= pqc_kem_add_vtable(&pqc_frodo976aes_vtable);
    rc |= pqc_kem_add_vtable(&pqc_frodo976shake_vtable);
    rc |= pqc_kem_add_vtable(&pqc_frodo1344aes_vtable);
    rc |= pqc_kem_add_vtable(&pqc_frodo1344shake_vtable);
    return rc;
}
