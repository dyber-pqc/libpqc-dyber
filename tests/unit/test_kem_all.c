/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Round-trip and tamper test for every registered KEM.
 *
 * Every algorithm that is not experimental (see pqc_set_experimental) must,
 * for each of TRIALS fresh key pairs:
 *   - encapsulate and decapsulate to the same shared secret, and
 *   - not reproduce that shared secret from a ciphertext with one bit
 *     flipped (decapsulation either fails or, with implicit rejection,
 *     returns a different secret).
 *
 * There is no allow-list: an algorithm is covered the moment it is
 * registered, and the only way to leave it out is to mark it experimental.
 *
 * Experimental algorithms are known not to work and are hidden from users
 * by default. They are listed as skipped unless PQC_TEST_EXPERIMENTAL=1,
 * in which case they are run and reported but cannot fail the test.
 *
 * Classic McEliece key generation takes seconds even optimised (up to a
 * minute in a Debug build), so it gets one trial instead of TRIALS, and
 * PQC_TEST_SKIP_SLOW_KEYGEN=1 skips it: the MemorySanitizer and Valgrind
 * jobs set that, since at their slowdown it would take most of an hour.
 * test_kat_mceliece_* exercise it in full under ASan and UBSan.
 *
 * PQC_TEST_TRIALS=N (1 to 3) lowers the number of trials for every KEM;
 * the MemorySanitizer and Valgrind jobs use 1.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc/pqc.h"

#define TRIALS 3

static int slow_keygen(const char *name)
{
    return strncmp(name, "Classic-McEliece-", 17) == 0;
}

static int env_flag(const char *name)
{
    const char *v = getenv(name);
    return v && v[0] && strcmp(v, "0") != 0;
}

/* Returns the number of trials (out of `trials`) that passed. */
static int run_kem(const char *name, int trials, int *errors)
{
    PQC_KEM *kem = pqc_kem_new(name);
    if (!kem) {
        fprintf(stderr, "  FAIL: %s is registered but pqc_kem_new() "
                        "returned NULL\n", name);
        *errors = 1;
        return 0;
    }

    size_t pk_len = pqc_kem_public_key_size(kem);
    size_t sk_len = pqc_kem_secret_key_size(kem);
    size_t ct_len = pqc_kem_ciphertext_size(kem);
    size_t ss_len = pqc_kem_shared_secret_size(kem);

    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *ct = calloc(1, ct_len);
    uint8_t *ss1 = calloc(1, ss_len);
    uint8_t *ss2 = calloc(1, ss_len);
    int passed = 0;

    if (!pk || !sk || !ct || !ss1 || !ss2 || ct_len == 0 || ss_len == 0) {
        fprintf(stderr, "  FAIL: %s (allocation or zero size)\n", name);
        *errors = 1;
        goto out;
    }

    for (int t = 0; t < trials; t++) {
        pqc_status_t rc;

        if ((rc = pqc_kem_keygen(kem, pk, sk)) != PQC_OK) {
            fprintf(stderr, "  %s: keygen returned %d\n", name, rc);
            continue;
        }
        if ((rc = pqc_kem_encaps(kem, ct, ss1, pk)) != PQC_OK) {
            fprintf(stderr, "  %s: encaps returned %d\n", name, rc);
            continue;
        }
        if ((rc = pqc_kem_decaps(kem, ss2, ct, sk)) != PQC_OK) {
            fprintf(stderr, "  %s: decaps returned %d\n", name, rc);
            continue;
        }
        if (memcmp(ss1, ss2, ss_len) != 0) {
            fprintf(stderr, "  %s: shared secrets differ\n", name);
            continue;
        }

        /* Flip one bit, at a different position in each trial. */
        size_t pos = (ct_len * (size_t)(2 * t + 1)) / (2 * TRIALS);
        ct[pos] ^= (uint8_t)(1u << (t & 7));
        memset(ss2, 0, ss_len);
        rc = pqc_kem_decaps(kem, ss2, ct, sk);
        if (rc == PQC_OK && memcmp(ss1, ss2, ss_len) == 0) {
            fprintf(stderr, "  %s: a ciphertext with bit %d of byte %zu "
                            "flipped gave the same shared secret\n",
                    name, t & 7, pos);
            continue;
        }
        passed++;
    }

    if (passed == trials)
        printf("  PASS: %s (pk=%zu sk=%zu ct=%zu ss=%zu)\n",
               name, pk_len, sk_len, ct_len, ss_len);

out:
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    pqc_kem_free(kem);
    return passed;
}

int main(void)
{
    pqc_init();
    pqc_set_experimental(1); /* enumerate everything that is registered */

    int run_experimental = env_flag("PQC_TEST_EXPERIMENTAL");
    int skip_slow = env_flag("PQC_TEST_SKIP_SLOW_KEYGEN");
    int max_trials = TRIALS;
    const char *tv = getenv("PQC_TEST_TRIALS");
    if (tv && atoi(tv) >= 1 && atoi(tv) < TRIALS)
        max_trials = atoi(tv);
    int count = pqc_kem_algorithm_count();
    int tested = 0, skipped = 0, failures = 0;

    printf("libpqc-dyber KEM round-trip and tamper tests\n");
    printf("============================================\n");
    printf("%d registered KEMs, up to %d trials each\n\n", count, max_trials);

    for (int i = 0; i < count; i++) {
        const char *name = pqc_kem_algorithm_name(i);
        int errors = 0;

        if (pqc_kem_is_experimental(name)) {
            if (!run_experimental) {
                printf("  SKIP: %s (experimental; PQC_TEST_EXPERIMENTAL=1 "
                       "runs it)\n", name);
                skipped++;
                continue;
            }
            int ok = run_kem(name, TRIALS, &errors);
            printf("  INFO: %s (experimental) %d/%d trials passed\n",
                   name, ok, TRIALS);
            continue;
        }
        if (slow_keygen(name) && skip_slow) {
            printf("  SKIP: %s (slow key generation; "
                   "PQC_TEST_SKIP_SLOW_KEYGEN is set)\n", name);
            skipped++;
            continue;
        }

        int trials = slow_keygen(name) ? 1 : max_trials;
        tested++;
        if (run_kem(name, trials, &errors) != trials || errors) {
            fprintf(stderr, "  FAIL: %s\n", name);
            failures++;
        }
    }

    printf("\n%d tested, %d skipped, %d failed\n",
           tested, skipped, failures);
    if (tested == 0) {
        fprintf(stderr, "FAIL: no KEM was tested\n");
        failures++;
    }

    pqc_cleanup();
    return failures > 0 ? 1 : 0;
}
