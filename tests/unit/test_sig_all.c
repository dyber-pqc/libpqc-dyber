/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Round-trip and tamper test for every registered signature scheme.
 *
 * Every algorithm that is not experimental (see pqc_set_experimental) must
 * sign and verify, and verification must reject:
 *   - a different message,
 *   - the signature with one bit flipped (three positions),
 *   - the public key with a bit flipped in each of eight bytes, and
 *     another key pair's public key,
 *   - the signature truncated by one byte.
 * A stateful scheme must also advance its secret key: a second signature
 * must verify and differ from the first.
 *
 * There is no allow-list: an algorithm is covered the moment it is
 * registered, and the only way to leave it out is to mark it experimental.
 *
 * Exceptions, each printed when it applies:
 *   - Experimental algorithms are known not to work and are hidden from
 *     users by default. They are skipped unless PQC_TEST_EXPERIMENTAL=1,
 *     in which case they run and are reported but cannot fail the test.
 *   - LARGE_TREE stateful parameter sets build 2^15 or more leaves per
 *     key generation and per signature, which takes minutes; they run
 *     when PQC_TEST_LARGE_TREES=1. A key generation that returns
 *     PQC_ERROR_NOT_SUPPORTED is reported as a skip (LMS H20 and H25
 *     cannot generate keys yet; see the README).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc/pqc.h"

static const uint8_t message[] =
    "libpqc-dyber test message for signature verification";
static const uint8_t other_message[] =
    "libpqc-dyber test message for signature verificatioN";

static const char *const LARGE_TREE[] = {
    "LMS-SHA256-H15", "LMS-SHA256-H20", "LMS-SHA256-H25",
    "XMSS-SHA2-16-256", "XMSS-SHA2-20-256", NULL
};

enum { RESULT_PASS, RESULT_FAIL, RESULT_SKIP };

static int env_flag(const char *name)
{
    const char *v = getenv(name);
    return v && v[0] && strcmp(v, "0") != 0;
}

static int in_list(const char *name, const char *const *list)
{
    for (int i = 0; list[i]; i++)
        if (strcmp(name, list[i]) == 0)
            return 1;
    return 0;
}

/*
 * The k-th (0..7) public-key byte to change: in the k-th sixteenth-wide
 * slot, offset by k where the slot has room, so the eight positions are
 * distinct and fall in different rows of a row-structured key.
 */
static size_t pk_tamper_pos(size_t pk_len, int k)
{
    size_t base = (pk_len * (size_t)(2 * k + 1)) / 16;
    size_t next = k == 7 ? pk_len : (pk_len * (size_t)(2 * k + 3)) / 16;
    return base + (size_t)k < next ? base + (size_t)k : base;
}

static pqc_status_t do_sign(const PQC_SIG *sig, uint8_t *out, size_t *len,
                            const uint8_t *msg, size_t msglen, uint8_t *sk)
{
    if (pqc_sig_is_stateful(sig))
        return pqc_sig_sign_stateful(sig, out, len, msg, msglen, sk);
    return pqc_sig_sign(sig, out, len, msg, msglen, sk);
}

/* Must be rejected; returns 1 (and reports) if it was accepted. */
static int accepted(const PQC_SIG *sig, const char *name, const char *what,
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *s, size_t slen, const uint8_t *pk)
{
    if (pqc_sig_verify(sig, msg, msglen, s, slen, pk) == PQC_OK) {
        fprintf(stderr, "  %s: verify accepted %s\n", name, what);
        return 1;
    }
    return 0;
}

static int run_sig(const char *name)
{
    PQC_SIG *sig = pqc_sig_new(name);
    if (!sig) {
        fprintf(stderr, "  %s: registered but pqc_sig_new() returned NULL\n",
                name);
        return RESULT_FAIL;
    }

    size_t pk_len = pqc_sig_public_key_size(sig);
    size_t sk_len = pqc_sig_secret_key_size(sig);
    size_t max_len = pqc_sig_max_signature_size(sig);
    int stateful = pqc_sig_is_stateful(sig);

    uint8_t *pk = calloc(1, pk_len);
    uint8_t *sk = calloc(1, sk_len);
    uint8_t *s1 = calloc(1, max_len);
    uint8_t *s2 = calloc(1, max_len);
    size_t len1 = max_len, len2 = max_len;
    int result = RESULT_FAIL, bad = 0;
    pqc_status_t rc;

    if (!pk || !sk || !s1 || !s2) {
        fprintf(stderr, "  %s: allocation failed\n", name);
        goto out;
    }

    rc = pqc_sig_keygen(sig, pk, sk);
    if (rc == PQC_ERROR_NOT_SUPPORTED) {
        printf("  SKIP: %s (key generation not supported)\n", name);
        result = RESULT_SKIP;
        goto out;
    }
    if (rc != PQC_OK) {
        fprintf(stderr, "  %s: keygen returned %d\n", name, rc);
        goto out;
    }

    rc = do_sign(sig, s1, &len1, message, sizeof(message), sk);
    if (rc != PQC_OK) {
        fprintf(stderr, "  %s: sign returned %d\n", name, rc);
        goto out;
    }
    if (len1 == 0 || len1 > max_len) {
        fprintf(stderr, "  %s: signature length %zu not in (0, %zu]\n",
                name, len1, max_len);
        goto out;
    }
    rc = pqc_sig_verify(sig, message, sizeof(message), s1, len1, pk);
    if (rc != PQC_OK) {
        fprintf(stderr, "  %s: verify returned %d\n", name, rc);
        goto out;
    }

    bad |= accepted(sig, name, "a different message", other_message,
                    sizeof(other_message), s1, len1, pk);

    static const int sig_pos[3] = { 0, 1, 2 }; /* start, middle, end */
    for (int k = 0; k < 3; k++) {
        size_t pos = sig_pos[k] == 0 ? 0
                   : sig_pos[k] == 1 ? len1 / 2 : len1 - 1;
        char what[96];
        s1[pos] ^= 0x01;
        snprintf(what, sizeof(what), "a signature with byte %zu changed", pos);
        bad |= accepted(sig, name, what, message, sizeof(message),
                        s1, len1, pk);
        s1[pos] ^= 0x01;
    }

    /*
     * A changed public key. One flipped bit is not enough for the
     * multivariate schemes: it changes one coefficient of one equation,
     * and when the signature's matching variables are zero (for UOV over
     * GF(256), about one signature in 128) that equation's value does not
     * change. One bit in each of eight bytes spread across the key makes
     * a miss negligible for every scheme, provided the eight changes land
     * in different equations: UOV stores the key in rows of m coefficients
     * (32 bytes for UOV-Is), and evenly spaced positions can all fall on
     * the same equation, whose changes then cancel with probability 1/q.
     * Adding k to each position moves every change to its own equation.
     */
    for (int k = 0; k < 8; k++)
        pk[pk_tamper_pos(pk_len, k)] ^= 0x01;
    bad |= accepted(sig, name, "a public key with eight bits changed",
                    message, sizeof(message), s1, len1, pk);
    for (int k = 0; k < 8; k++)
        pk[pk_tamper_pos(pk_len, k)] ^= 0x01;

    /* Another key pair's public key. */
    {
        uint8_t *pk2 = calloc(1, pk_len), *sk2 = calloc(1, sk_len);
        if (pk2 && sk2 && pqc_sig_keygen(sig, pk2, sk2) == PQC_OK)
            bad |= accepted(sig, name, "another key pair's public key",
                            message, sizeof(message), s1, len1, pk2);
        else {
            fprintf(stderr, "  %s: second key generation failed\n", name);
            bad = 1;
        }
        free(pk2); free(sk2);
    }

    bad |= accepted(sig, name, "a signature truncated by one byte",
                    message, sizeof(message), s1, len1 - 1, pk);

    if (stateful) {
        rc = do_sign(sig, s2, &len2, message, sizeof(message), sk);
        if (rc != PQC_OK) {
            fprintf(stderr, "  %s: second stateful sign returned %d\n",
                    name, rc);
            goto out;
        }
        if (pqc_sig_verify(sig, message, sizeof(message), s2, len2, pk)
                != PQC_OK) {
            fprintf(stderr, "  %s: second stateful signature does not "
                            "verify\n", name);
            bad = 1;
        }
        if (len1 == len2 && memcmp(s1, s2, len1) == 0) {
            fprintf(stderr, "  %s: second stateful signature is identical "
                            "to the first (state did not advance)\n", name);
            bad = 1;
        }
    }

    if (!bad) {
        printf("  PASS: %s (pk=%zu sk=%zu sig=%zu/%zu)%s\n",
               name, pk_len, sk_len, len1, max_len,
               stateful ? " [stateful]" : "");
        result = RESULT_PASS;
    }

out:
    free(pk); free(sk); free(s1); free(s2);
    pqc_sig_free(sig);
    return result;
}

int main(void)
{
    pqc_init();
    pqc_set_experimental(1); /* enumerate everything that is registered */

    int run_experimental = env_flag("PQC_TEST_EXPERIMENTAL");
    int run_large = env_flag("PQC_TEST_LARGE_TREES");
    int count = pqc_sig_algorithm_count();
    int tested = 0, skipped = 0, failures = 0;

    printf("libpqc-dyber signature round-trip and tamper tests\n");
    printf("==================================================\n");
    printf("%d registered signature schemes\n\n", count);

    for (int i = 0; i < count; i++) {
        const char *name = pqc_sig_algorithm_name(i);

        if (pqc_sig_is_experimental(name)) {
            if (!run_experimental) {
                printf("  SKIP: %s (experimental; PQC_TEST_EXPERIMENTAL=1 "
                       "runs it)\n", name);
                skipped++;
                continue;
            }
            int r = run_sig(name);
            printf("  INFO: %s (experimental) %s\n", name,
                   r == RESULT_PASS ? "passed" : "did not pass");
            continue;
        }
        if (in_list(name, LARGE_TREE) && !run_large) {
            printf("  SKIP: %s (large tree; PQC_TEST_LARGE_TREES=1 runs it)\n",
                   name);
            skipped++;
            continue;
        }

        int r = run_sig(name);
        if (r == RESULT_SKIP) {
            skipped++;
        } else {
            tested++;
            if (r == RESULT_FAIL) {
                fprintf(stderr, "  FAIL: %s\n", name);
                failures++;
            }
        }
    }

    printf("\n%d tested, %d skipped, %d failed\n", tested, skipped, failures);
    if (tested == 0) {
        fprintf(stderr, "FAIL: no signature scheme was tested\n");
        failures++;
    }

    pqc_cleanup();
    return failures > 0 ? 1 : 0;
}
