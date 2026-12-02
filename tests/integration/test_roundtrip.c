/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Integration test: full round-trip for all algorithm types.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc/pqc.h"
#include "pqc/pqc_config.h"
#include "pqc/hybrid.h"

/* Whether name is one of the hybrids the library lists (the standard
 * hybrids, e.g. X25519MLKEM768, have no '+' in their names). */
static int listed_hybrid_kem(const char *name)
{
#if defined(PQC_ENABLE_HYBRID)
    for (int i = 0; i < pqc_hybrid_kem_count(); i++)
        if (strcmp(pqc_hybrid_kem_name(i), name) == 0) return 1;
#else
    (void)name;
#endif
    return 0;
}

static int listed_hybrid_sig(const char *name)
{
#if defined(PQC_ENABLE_HYBRID)
    for (int i = 0; i < pqc_hybrid_sig_count(); i++)
        if (strcmp(pqc_hybrid_sig_name(i), name) == 0) return 1;
#else
    (void)name;
#endif
    return 0;
}

int main(void) {
    pqc_init();

    printf("libpqc-dyber Integration Test\n");
    printf("=============================\n\n");

    printf("Library version: %s\n", pqc_version());
    printf("KEM algorithms:  %d\n", pqc_kem_algorithm_count());
    printf("SIG algorithms:  %d\n", pqc_sig_algorithm_count());
    printf("\n");

    /* List all algorithms */
    printf("Available KEM algorithms:\n");
    for (int i = 0; i < pqc_kem_algorithm_count(); i++) {
        printf("  - %s\n", pqc_kem_algorithm_name(i));
    }

    printf("\nAvailable Signature algorithms:\n");
    for (int i = 0; i < pqc_sig_algorithm_count(); i++) {
        printf("  - %s%s\n", pqc_sig_algorithm_name(i),
               pqc_sig_is_enabled(pqc_sig_algorithm_name(i)) ? "" : " (disabled)");
    }

    /* pqc_algorithm_info() agrees with the KEM and signature registries
     * (it was declared but not defined before 0.4.0). */
    {
        pqc_algorithm_info_t info;
        int bad = 0;
        for (int i = 0; i < pqc_kem_algorithm_count(); i++) {
            const char *n = pqc_kem_algorithm_name(i);
            PQC_KEM *k = pqc_kem_new(n);
            if (pqc_algorithm_info(n, &info) != PQC_OK || !k ||
                strcmp(info.name, n) != 0 || !info.enabled ||
                (info.type != PQC_ALG_TYPE_KEM &&
                 info.type != PQC_ALG_TYPE_HYBRID_KEM) ||
                info.security_level != pqc_kem_security_level(k) ||
                (info.type == PQC_ALG_TYPE_HYBRID_KEM) != listed_hybrid_kem(n)) {
                printf("FAIL: pqc_algorithm_info(\"%s\")\n", n);
                bad = 1;
            }
            pqc_kem_free(k);
        }
        for (int i = 0; i < pqc_sig_algorithm_count(); i++) {
            const char *n = pqc_sig_algorithm_name(i);
            PQC_SIG *s = pqc_sig_new(n);
            pqc_alg_type_t want = !s ? PQC_ALG_TYPE_SIG
                : pqc_sig_is_stateful(s) ? PQC_ALG_TYPE_SIG_STATEFUL
                : listed_hybrid_sig(n) ? PQC_ALG_TYPE_HYBRID_SIG : PQC_ALG_TYPE_SIG;
            if (pqc_algorithm_info(n, &info) != PQC_OK || !s ||
                strcmp(info.name, n) != 0 || !info.enabled ||
                info.type != want ||
                info.security_level != pqc_sig_security_level(s)) {
                printf("FAIL: pqc_algorithm_info(\"%s\")\n", n);
                bad = 1;
            }
            pqc_sig_free(s);
        }
        if (pqc_algorithm_info("no-such-algorithm", &info) != PQC_ERROR_NOT_SUPPORTED ||
            pqc_algorithm_info(NULL, &info) != PQC_ERROR_INVALID_ARGUMENT) {
            printf("FAIL: pqc_algorithm_info error cases\n");
            bad = 1;
        }
        if (bad)
            return 1;
        printf("\npqc_algorithm_info: consistent for every algorithm\n");
    }

    printf("\nAll integration tests passed.\n");

    pqc_cleanup();
    return 0;
}
