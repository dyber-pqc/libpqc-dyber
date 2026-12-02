/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * API checks for pre-hash signing (HashML-DSA, HashSLH-DSA) and ML-DSA
 * external mu. Correctness against NIST's vectors is checked by
 * tests/kat/test_kat_sig_acvp (siggen-ph, sigver-ph, siggen-mu, sigver-mu);
 * this checks what those vectors cannot: domain separation between the
 * pure, pre-hash and hash-function variants, argument handling, agreement
 * between the message and digest entry points, the round trip from
 * pqc_sig_compute_mu, and that other algorithms refuse.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"

static int failures;

static void check(int ok, const char *alg, const char *what)
{
    printf("  %s  %s: %s\n", ok ? "PASS" : "FAIL", alg, what);
    if (!ok) failures++;
}

static const uint8_t msg[] = "pre-hash test message";
static const uint8_t ctx[] = "context";

static void test_prehash(const char *alg)
{
    PQC_SIG *s = pqc_sig_new(alg);
    uint8_t *pk, *sk, *sg, *sg2, dg[32], big[256];
    size_t sl = 0, sl2 = 0, ml = sizeof msg - 1, cl = sizeof ctx - 1;

    if (!s) { printf("  SKIP  %s (not in this build)\n", alg); return; }
    pk = malloc(pqc_sig_public_key_size(s));
    sk = malloc(pqc_sig_secret_key_size(s));
    sg = malloc(pqc_sig_max_signature_size(s));
    sg2 = malloc(pqc_sig_max_signature_size(s));
    if (!pk || !sk || !sg || !sg2) { failures++; return; }
    memset(big, 0x5a, sizeof big);

    check(pqc_sig_keygen(s, pk, sk) == PQC_OK, alg, "keygen");
    check(pqc_sig_sign_prehash(s, sg, &sl, msg, ml, ctx, cl,
                               PQC_PREHASH_SHA2_256, sk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHA2_256,
                                 sg, sl, pk) == PQC_OK,
          alg, "HashSign / HashVerify round trip (SHA2-256)");

    pqc_sha256(dg, msg, ml);
    check(pqc_sig_verify_digest(s, dg, sizeof dg, ctx, cl,
                                PQC_PREHASH_SHA2_256, sg, sl, pk) == PQC_OK,
          alg, "verify_digest accepts it with the caller's SHA-256");
    check(pqc_sig_sign_digest(s, sg2, &sl2, dg, sizeof dg, ctx, cl,
                              PQC_PREHASH_SHA2_256, sk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHA2_256,
                                 sg2, sl2, pk) == PQC_OK,
          alg, "sign_digest output verifies with verify_prehash");

    check(pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHA3_256,
                                 sg, sl, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "rejected under another hash function of the same length");
    check(pqc_sig_verify_ctx(s, msg, ml, ctx, cl, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "a pre-hash signature is not a pure signature");
    check(pqc_sig_verify_ctx(s, dg, sizeof dg, ctx, cl, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "nor a pure signature of the digest");
    check(pqc_sig_verify_prehash(s, msg, ml - 1, ctx, cl, PQC_PREHASH_SHA2_256,
                                 sg, sl, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "rejected for another message");
    check(pqc_sig_verify_prehash(s, msg, ml, ctx, cl - 1, PQC_PREHASH_SHA2_256,
                                 sg, sl, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "rejected for another context");

    check(pqc_sig_sign_ctx(s, sg2, &sl2, msg, ml, ctx, cl, sk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHA2_256,
                                 sg2, sl2, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "a pure signature is not a pre-hash signature");

    check(pqc_sig_sign_prehash(s, sg2, &sl2, msg, ml, ctx, cl,
                               PQC_PREHASH_SHAKE256, sk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHAKE256,
                                 sg2, sl2, pk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, PQC_PREHASH_SHA2_512,
                                 sg2, sl2, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "SHAKE256 round trip; rejected as SHA2-512 (both 64 bytes)");

    /* Argument handling. */
    check(pqc_sig_sign_digest(s, sg2, &sl2, dg, sizeof dg - 1, ctx, cl,
                              PQC_PREHASH_SHA2_256, sk) ==
              PQC_ERROR_INVALID_ARGUMENT &&
          pqc_sig_verify_digest(s, dg, sizeof dg - 1, ctx, cl,
                                PQC_PREHASH_SHA2_256, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "digest of the wrong length refused / rejected");
    check(pqc_sig_sign_prehash(s, sg2, &sl2, msg, ml, ctx, cl,
                               (pqc_prehash_t)99, sk) == PQC_ERROR_NOT_SUPPORTED &&
          pqc_sig_verify_prehash(s, msg, ml, ctx, cl, (pqc_prehash_t)0,
                                 sg, sl, pk) == PQC_ERROR_NOT_SUPPORTED,
          alg, "unknown hash function is NOT_SUPPORTED");
    check(pqc_sig_sign_prehash(s, sg2, &sl2, msg, ml, big, 256,
                               PQC_PREHASH_SHA2_256, sk) ==
              PQC_ERROR_INVALID_ARGUMENT &&
          pqc_sig_verify_prehash(s, msg, ml, big, 256, PQC_PREHASH_SHA2_256,
                                 sg, sl, pk) == PQC_ERROR_VERIFICATION_FAILED,
          alg, "256-byte context refused / rejected");
    check(pqc_sig_sign_prehash(s, sg2, &sl2, msg, ml, big, 255,
                               PQC_PREHASH_SHA2_384, sk) == PQC_OK &&
          pqc_sig_verify_prehash(s, msg, ml, big, 255, PQC_PREHASH_SHA2_384,
                                 sg2, sl2, pk) == PQC_OK,
          alg, "255-byte context accepted");

    free(pk); free(sk); free(sg); free(sg2);
    pqc_sig_free(s);
}

static void test_mu(const char *alg)
{
    PQC_SIG *s = pqc_sig_new(alg);
    uint8_t *pk, *sk, *sg, mu[PQC_SIG_MU_BYTES], mu2[PQC_SIG_MU_BYTES];
    size_t sl = 0, ml = sizeof msg - 1, cl = sizeof ctx - 1;

    if (!s) { printf("  SKIP  %s (not in this build)\n", alg); return; }
    pk = malloc(pqc_sig_public_key_size(s));
    sk = malloc(pqc_sig_secret_key_size(s));
    sg = malloc(pqc_sig_max_signature_size(s));
    if (!pk || !sk || !sg) { failures++; return; }

    check(pqc_sig_keygen(s, pk, sk) == PQC_OK, alg, "keygen");
    check(pqc_sig_compute_mu(s, mu, msg, ml, ctx, cl, pk) == PQC_OK &&
          pqc_sig_sign_mu(s, sg, &sl, mu, sizeof mu, sk) == PQC_OK &&
          pqc_sig_verify_ctx(s, msg, ml, ctx, cl, sg, sl, pk) == PQC_OK,
          alg, "sign_mu(compute_mu(M, ctx)) is an ML-DSA signature of M, ctx");
    check(pqc_sig_verify_mu(s, mu, sizeof mu, sg, sl, pk) == PQC_OK,
          alg, "verify_mu accepts it");
    check(pqc_sig_sign_ctx(s, sg, &sl, msg, ml, ctx, cl, sk) == PQC_OK &&
          pqc_sig_verify_mu(s, mu, sizeof mu, sg, sl, pk) == PQC_OK,
          alg, "verify_mu accepts a pqc_sig_sign_ctx signature");
    check(pqc_sig_compute_mu(s, mu2, msg, ml, NULL, 0, pk) == PQC_OK &&
          memcmp(mu, mu2, sizeof mu) != 0 &&
          pqc_sig_verify_mu(s, mu2, sizeof mu2, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "mu binds the context");
    mu[0] ^= 1;
    check(pqc_sig_verify_mu(s, mu, sizeof mu, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "rejected for another mu");
    check(pqc_sig_sign_mu(s, sg, &sl, mu, sizeof mu - 1, sk) ==
              PQC_ERROR_INVALID_ARGUMENT &&
          pqc_sig_verify_mu(s, mu, sizeof mu - 1, sg, sl, pk) ==
              PQC_ERROR_VERIFICATION_FAILED,
          alg, "mu of the wrong length refused / rejected");

    free(pk); free(sk); free(sg);
    pqc_sig_free(s);
}

static void test_refused(const char *alg, int prehash, int mu)
{
    PQC_SIG *s = pqc_sig_new(alg);
    uint8_t buf[64] = {0}, sig[64] = {0}, key[64] = {0};
    size_t sl = 0;

    if (!s) { printf("  SKIP  %s (not in this build)\n", alg); return; }
    if (!prehash)
        check(pqc_sig_sign_prehash(s, sig, &sl, msg, 4, NULL, 0,
                                   PQC_PREHASH_SHA2_256, key) ==
                  PQC_ERROR_NOT_SUPPORTED &&
              pqc_sig_verify_digest(s, buf, 32, NULL, 0, PQC_PREHASH_SHA2_256,
                                    sig, sizeof sig, key) ==
                  PQC_ERROR_NOT_SUPPORTED,
              alg, "pre-hash signing is NOT_SUPPORTED");
    if (!mu)
        check(pqc_sig_compute_mu(s, buf, msg, 4, NULL, 0, key) ==
                  PQC_ERROR_NOT_SUPPORTED &&
              pqc_sig_sign_mu(s, sig, &sl, buf, 64, key) ==
                  PQC_ERROR_NOT_SUPPORTED &&
              pqc_sig_verify_mu(s, buf, 64, sig, sizeof sig, key) ==
                  PQC_ERROR_NOT_SUPPORTED,
              alg, "external mu is NOT_SUPPORTED");
    pqc_sig_free(s);
}

int main(void)
{
    static const struct { pqc_prehash_t h; size_t n; } sizes[] = {
        { PQC_PREHASH_SHA2_224, 28 }, { PQC_PREHASH_SHA2_256, 32 },
        { PQC_PREHASH_SHA2_384, 48 }, { PQC_PREHASH_SHA2_512, 64 },
        { PQC_PREHASH_SHA2_512_224, 28 }, { PQC_PREHASH_SHA2_512_256, 32 },
        { PQC_PREHASH_SHA3_224, 28 }, { PQC_PREHASH_SHA3_256, 32 },
        { PQC_PREHASH_SHA3_384, 48 }, { PQC_PREHASH_SHA3_512, 64 },
        { PQC_PREHASH_SHAKE128, 32 }, { PQC_PREHASH_SHAKE256, 64 },
    };
    size_t i;
    int ok = 1;

    printf("Pre-hash signing and external mu\n");
    if (pqc_init() != PQC_OK) return 2;

    for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++)
        ok &= pqc_prehash_digest_size(sizes[i].h) == sizes[i].n;
    ok &= pqc_prehash_digest_size((pqc_prehash_t)0) == 0;
    check(ok, "pqc_prehash_digest_size", "FIPS 204 / 205 output lengths");

    test_prehash("ML-DSA-44");
    test_prehash("ML-DSA-87");
    test_prehash("SLH-DSA-SHA2-128f");
    test_prehash("SLH-DSA-SHAKE-128f");
    test_mu("ML-DSA-44");
    test_mu("ML-DSA-65");
    test_refused("SLH-DSA-SHA2-128f", 1, 0);
    test_refused("FN-DSA-512", 0, 0);
    test_refused("MAYO-1", 0, 0);
    test_refused("LMS-SHA256-H10", 0, 0);

    pqc_cleanup();
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
