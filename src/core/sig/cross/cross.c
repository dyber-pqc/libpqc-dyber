/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS registration. The implementation is the CROSS v2.2 reference
 * (ref/, see README.md), one translation unit per parameter set
 * (cross_rsdp_*.c).
 */

#include "pqc/common.h"
#include "core/sig/sig_internal.h"

extern const pqc_sig_vtable_t pqc_cross_rsdp_128_fast_vtable;
extern const pqc_sig_vtable_t pqc_cross_rsdp_128_small_vtable;
extern const pqc_sig_vtable_t pqc_cross_rsdp_192_fast_vtable;
extern const pqc_sig_vtable_t pqc_cross_rsdp_192_small_vtable;
extern const pqc_sig_vtable_t pqc_cross_rsdp_256_fast_vtable;
extern const pqc_sig_vtable_t pqc_cross_rsdp_256_small_vtable;

int pqc_sig_cross_register(void)
{
    int rc = 0;
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_128_fast_vtable);
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_128_small_vtable);
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_192_fast_vtable);
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_192_small_vtable);
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_256_fast_vtable);
    rc |= pqc_sig_add_vtable(&pqc_cross_rsdp_256_small_vtable);
    return rc;
}
