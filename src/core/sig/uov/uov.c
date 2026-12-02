/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * UOV registration. The implementation is the UOV round-2 reference
 * (ref/, see README.md), one translation unit per parameter set (uov1.c,
 * uov3.c, uov5.c). Each exports its vtable under the reference's
 * PQOV_NAMESPACE() prefix.
 */

#include "pqc/common.h"
#include "core/sig/sig_internal.h"

extern const pqc_sig_vtable_t pqov_uov_Is_ref_vtable;
extern const pqc_sig_vtable_t pqov_uov_III_ref_vtable;
extern const pqc_sig_vtable_t pqov_uov_V_ref_vtable;

int pqc_sig_uov_register(void)
{
    int rc = 0;
    rc |= pqc_sig_add_vtable(&pqov_uov_Is_ref_vtable);
    rc |= pqc_sig_add_vtable(&pqov_uov_III_ref_vtable);
    rc |= pqc_sig_add_vtable(&pqov_uov_V_ref_vtable);
    return rc;
}
