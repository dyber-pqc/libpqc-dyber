/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * pqc_algorithm_info() (pqc/algorithms.h).
 *
 * Declared in the public header since the first release but never
 * defined, so a program (or binding, such as the Rust one) that called it
 * failed to link. It reads the same registries as pqc_kem_new() and
 * pqc_sig_new(), so it describes exactly the algorithms those accept.
 */

#include <string.h>

#include "pqc/algorithms.h"
#include "pqc/hybrid.h"
#include "pqc/pqc_config.h"
#include "core/kem/kem_internal.h"
#include "core/sig/sig_internal.h"

#if defined(PQC_ENABLE_HYBRID)
static int is_hybrid(const char *name, int (*count)(void),
                     const char *(*nth)(int))
{
    int i, n = count();
    for (i = 0; i < n; i++) {
        const char *h = nth(i);
        if (h != NULL && strcmp(h, name) == 0)
            return 1;
    }
    return 0;
}
#endif

pqc_status_t pqc_algorithm_info(const char *name, pqc_algorithm_info_t *info)
{
    const pqc_kem_vtable_t *kv;
    const pqc_sig_vtable_t *sv;

    if (name == NULL || info == NULL)
        return PQC_ERROR_INVALID_ARGUMENT;

    kv = pqc_kem_find_vtable(name);
    if (kv != NULL) {
        info->name = kv->algorithm_name;
        info->type = PQC_ALG_TYPE_KEM;
#if defined(PQC_ENABLE_HYBRID)
        if (is_hybrid(name, pqc_hybrid_kem_count, pqc_hybrid_kem_name))
            info->type = PQC_ALG_TYPE_HYBRID_KEM;
#endif
        info->security_level = kv->security_level;
        info->nist_standard = kv->nist_standard;
        info->enabled = 1;
        return PQC_OK;
    }

    sv = pqc_sig_find_vtable(name);
    if (sv != NULL) {
        info->name = sv->algorithm_name;
        info->type = sv->is_stateful ? PQC_ALG_TYPE_SIG_STATEFUL
                                     : PQC_ALG_TYPE_SIG;
#if defined(PQC_ENABLE_HYBRID)
        if (is_hybrid(name, pqc_hybrid_sig_count, pqc_hybrid_sig_name))
            info->type = PQC_ALG_TYPE_HYBRID_SIG;
#endif
        info->security_level = sv->security_level;
        info->nist_standard = sv->nist_standard;
        info->enabled = 1;
        return PQC_OK;
    }

    return PQC_ERROR_NOT_SUPPORTED;
}
