/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * MAYO registration. The implementation is MAYO-C, the MAYO team's
 * round-2 implementation (ref/, see README.md), one translation unit per
 * parameter set (mayo1.c, mayo2.c, mayo3.c, mayo5.c).
 */

#include "pqc/common.h"
#include "core/sig/sig_internal.h"

extern const pqc_sig_vtable_t pqc_mayo1_vtable;
extern const pqc_sig_vtable_t pqc_mayo2_vtable;
extern const pqc_sig_vtable_t pqc_mayo3_vtable;
extern const pqc_sig_vtable_t pqc_mayo5_vtable;

int pqc_sig_mayo_register(void)
{
    int rc = 0;
    rc |= pqc_sig_add_vtable(&pqc_mayo1_vtable);
    rc |= pqc_sig_add_vtable(&pqc_mayo2_vtable);
    rc |= pqc_sig_add_vtable(&pqc_mayo3_vtable);
    rc |= pqc_sig_add_vtable(&pqc_mayo5_vtable);
    return rc;
}
