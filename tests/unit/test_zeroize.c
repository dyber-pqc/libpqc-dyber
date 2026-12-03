/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Checks that no secret-dependent data is left on the stack after key
 * generation, encapsulation, decapsulation or signing (docs/zeroization.md).
 *
 * The KEM and signature dispatchers zero the stack an algorithm used when
 * it returns (pqc_stack_wipe, sized per algorithm by stack_wipe_bytes in
 * its vtable). For every algorithm and operation this test
 *
 *   1. fills a large stack region with the byte 0xA5,
 *   2. runs the operation through the public API from the same stack
 *      depth, so its frames fall inside that region,
 *   3. reads the region back.
 *
 * After a correct wipe the region holds 0xA5 (never touched), zeros
 * (wiped), and a little bookkeeping that is not the algorithm's: the
 * return addresses, saved registers and stack canaries of the wipe's own
 * frames, and the frames of this harness and of the dispatcher above the
 * algorithm. Anything else is data the algorithm left behind and the wipe
 * did not reach -- typically because the algorithm now uses more stack
 * than its stack_wipe_bytes. The allowance below is generous for
 * bookkeeping and far below what an uncovered frame leaves.
 *
 * Reading the region relies on stack layout, so the test is skipped where
 * the stack is not what it seems: AddressSanitizer (locals may live on a
 * fake heap stack), MemorySanitizer (the read is of memory it considers
 * uninitialised), and MSVC runtime checks (/RTC fill every frame).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pqc/pqc.h"

#if defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(memory_sanitizer)
#    define ZT_SKIP "built with AddressSanitizer or MemorySanitizer"
#  endif
#endif
#if !defined(ZT_SKIP) && defined(__SANITIZE_ADDRESS__)
#  define ZT_SKIP "built with AddressSanitizer"
#endif
#if !defined(ZT_SKIP) && defined(__MSVC_RUNTIME_CHECKS)
#  define ZT_SKIP "built with MSVC runtime checks (/RTC)"
#endif

#if defined(_MSC_VER)
#  define ZT_NOINLINE __declspec(noinline)
#else
#  define ZT_NOINLINE __attribute__((noinline))
#endif

#ifndef ZT_SKIP

/* Larger than any algorithm's stack use (HQC-256 decapsulation, about
 * 210 KiB, is the largest), and small enough for Windows' 1 MiB stack. */
#define REGION ((size_t)448 * 1024)

#define PAINT 0xA5

/* Reading what the previous call left in this stack region is the point. */
#if defined(__GNUC__) && !defined(__clang__)
#  pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#  pragma GCC diagnostic ignored "-Wuninitialized"
#endif

struct scan_result {
    size_t touched;     /* depth reached below the call site */
    size_t residue;     /* bytes neither PAINT nor zero */
};

/*
 * One function both paints and reads, so the array lies at the same
 * address both times (same caller, same frame layout).
 */
static ZT_NOINLINE void stack_region(int read_back, struct scan_result *r)
{
    volatile uint8_t buf[REGION];
    size_t i, first;

    if (!read_back) {
        for (i = 0; i < REGION; i++)
            buf[i] = PAINT;
        return;
    }
    /* buf[0] is the deepest byte: count up to the first one touched. */
    for (first = 0; first < REGION && buf[first] == PAINT; first++)
        ;
    r->touched = REGION - first;
    r->residue = 0;
    for (i = first; i < REGION; i++) {
        uint8_t b = buf[i];
        if (b != PAINT && b != 0)
            r->residue++;
    }
}

/* ---- the operations, through the public API ---------------------- */

static PQC_KEM *g_kem;
static PQC_SIG *g_sig;
static uint8_t *g_pk, *g_sk, *g_ct, *g_ss, *g_sigbuf;
static size_t g_siglen;
static pqc_status_t g_rc;

static ZT_NOINLINE void op_kem_keygen(void) { g_rc = pqc_kem_keygen(g_kem, g_pk, g_sk); }
static ZT_NOINLINE void op_kem_encaps(void) { g_rc = pqc_kem_encaps(g_kem, g_ct, g_ss, g_pk); }
static ZT_NOINLINE void op_kem_decaps(void) { g_rc = pqc_kem_decaps(g_kem, g_ss, g_ct, g_sk); }
static ZT_NOINLINE void op_sig_keygen(void) { g_rc = pqc_sig_keygen(g_sig, g_pk, g_sk); }
static ZT_NOINLINE void op_sig_sign(void)
{
    static const uint8_t msg[] = "zeroization test message";
    if (pqc_sig_is_stateful(g_sig))
        g_rc = pqc_sig_sign_stateful(g_sig, g_sigbuf, &g_siglen,
                                     msg, sizeof msg, g_sk);
    else
        g_rc = pqc_sig_sign(g_sig, g_sigbuf, &g_siglen, msg, sizeof msg, g_sk);
}

static ZT_NOINLINE void measure(void (*op)(void), struct scan_result *r)
{
    stack_region(0, r);
    op();
    stack_region(1, r);
}

static int failures, checks;

static void check(const char *alg, const char *opname, void (*op)(void))
{
    struct scan_result r;
    size_t allowance;

    measure(op, &r);
    checks++;
    /* Bookkeeping: harness and dispatcher frames, plus per 4 KiB wiped,
     * the wipe's own return address, saved registers and canary. Measured
     * with gcc 13, clang and MSVC, the largest is under 64 bytes per 4 KiB
     * with at least 600 bytes to spare; with the wipe disabled every
     * operation leaves more than this. */
    allowance = 512 + (r.touched / 4096 + 1) * 64;

    if (g_rc != PQC_OK) {
        printf("FAIL %-28s %-7s returned %d\n", alg, opname, (int)g_rc);
        failures++;
    } else if (r.touched >= REGION) {
        printf("FAIL %-28s %-7s used the whole %u-byte test region; "
               "enlarge REGION\n", alg, opname, (unsigned)REGION);
        failures++;
    } else if (r.residue > allowance) {
        printf("FAIL %-28s %-7s %7u bytes deep, %6u bytes left behind "
               "(allowed %u): raise stack_wipe_bytes for this algorithm\n",
               alg, opname, (unsigned)r.touched, (unsigned)r.residue,
               (unsigned)allowance);
        failures++;
    } else {
        printf("ok   %-28s %-7s %7u bytes deep, %6u left (allowed %u)\n",
               alg, opname, (unsigned)r.touched, (unsigned)r.residue,
               (unsigned)allowance);
    }
}

static int skip_slow(const char *name)
{
    const char *e = getenv("PQC_TEST_SKIP_SLOW_KEYGEN");
    int skip_mceliece = e != NULL && e[0] == '1';
    if (skip_mceliece && strncmp(name, "Classic-McEliece", 16) == 0)
        return 1;
    /* Stateful sets above height 10 run the same code on a bigger tree. */
    if (strstr(name, "-H15") || strstr(name, "-H20") || strstr(name, "-H25") ||
        strstr(name, "-16-256") || strstr(name, "-20-256"))
        return 1;
    return 0;
}

static void test_kems(void)
{
    int i, n;
    n = pqc_kem_algorithm_count();
    for (i = 0; i < n; i++) {
        const char *name = pqc_kem_algorithm_name(i);
        if (skip_slow(name)) {
            printf("skip %s\n", name);
            continue;
        }
        g_kem = pqc_kem_new(name);
        if (!g_kem) {
            printf("FAIL %s: pqc_kem_new\n", name);
            failures++;
            continue;
        }
        g_pk = (uint8_t *)malloc(pqc_kem_public_key_size(g_kem));
        g_sk = (uint8_t *)malloc(pqc_kem_secret_key_size(g_kem));
        g_ct = (uint8_t *)malloc(pqc_kem_ciphertext_size(g_kem));
        g_ss = (uint8_t *)malloc(pqc_kem_shared_secret_size(g_kem));
        if (g_pk && g_sk && g_ct && g_ss) {
            check(name, "keygen", op_kem_keygen);
            check(name, "encaps", op_kem_encaps);
            check(name, "decaps", op_kem_decaps);
            /* The implicit-rejection path of a tampered ciphertext. The
             * byte is in the middle: for the hybrids that is the ML-KEM
             * part, whereas the first byte of a SecP256r1MLKEM768
             * ciphertext is the P-256 point prefix, which is rejected
             * openly as malformed, not implicitly. */
            g_ct[pqc_kem_ciphertext_size(g_kem) / 2] ^= 1;
            check(name, "decaps*", op_kem_decaps);
        } else {
            printf("FAIL %s: allocation\n", name);
            failures++;
        }
        free(g_pk); free(g_sk); free(g_ct); free(g_ss);
        pqc_kem_free(g_kem);
    }
}

static void test_sigs(void)
{
    int i, n;
    n = pqc_sig_algorithm_count();
    for (i = 0; i < n; i++) {
        const char *name = pqc_sig_algorithm_name(i);
        if (skip_slow(name)) {
            printf("skip %s\n", name);
            continue;
        }
        g_sig = pqc_sig_new(name);
        if (!g_sig) {
            printf("FAIL %s: pqc_sig_new\n", name);
            failures++;
            continue;
        }
        g_pk = (uint8_t *)malloc(pqc_sig_public_key_size(g_sig));
        g_sk = (uint8_t *)malloc(pqc_sig_secret_key_size(g_sig));
        g_sigbuf = (uint8_t *)malloc(pqc_sig_max_signature_size(g_sig));
        if (g_pk && g_sk && g_sigbuf) {
            check(name, "keygen", op_sig_keygen);
            check(name, "sign", op_sig_sign);
        } else {
            printf("FAIL %s: allocation\n", name);
            failures++;
        }
        free(g_pk); free(g_sk); free(g_sigbuf);
        pqc_sig_free(g_sig);
    }
}

int main(void)
{
    pqc_set_experimental(1);    /* cover every built algorithm */
    test_kems();
    test_sigs();
    printf("%d of %d checks failed\n", failures, checks);
    return failures ? 1 : 0;
}

#else /* ZT_SKIP */

int main(void)
{
    printf("test_zeroize: skipped, %s\n", ZT_SKIP);
    return 77;
}

#endif
