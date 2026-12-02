/*
 * libpqc-dyber packaging consumer test
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Links the installed library (through the CMake package or pkg-config) and
 * runs an ML-KEM-768 round trip and an ML-DSA-65 signature, so a package
 * that installs broken headers, a wrong library or a library without the
 * standard algorithms fails here.
 */

#include <pqc/pqc.h>
#include <pqc/pqc_config.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int kem_roundtrip(const char *alg)
{
    PQC_KEM *kem = pqc_kem_new(alg);
    uint8_t *pk, *sk, *ct, *ss1, *ss2;
    int ok;

    if (kem == NULL) {
        fprintf(stderr, "%s not available\n", alg);
        return 0;
    }
    pk = malloc(pqc_kem_public_key_size(kem));
    sk = malloc(pqc_kem_secret_key_size(kem));
    ct = malloc(pqc_kem_ciphertext_size(kem));
    ss1 = malloc(pqc_kem_shared_secret_size(kem));
    ss2 = malloc(pqc_kem_shared_secret_size(kem));
    ok = pk && sk && ct && ss1 && ss2
        && pqc_kem_keygen(kem, pk, sk) == PQC_OK
        && pqc_kem_encaps(kem, ct, ss1, pk) == PQC_OK
        && pqc_kem_decaps(kem, ss2, ct, sk) == PQC_OK
        && memcmp(ss1, ss2, pqc_kem_shared_secret_size(kem)) == 0;
    free(pk); free(sk); free(ct); free(ss1); free(ss2);
    pqc_kem_free(kem);
    return ok;
}

static int sig_roundtrip(const char *alg)
{
    static const uint8_t msg[] = "packaged libpqc-dyber";
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t *pk, *sk, *s;
    size_t slen;
    int ok;

    if (sig == NULL) {
        fprintf(stderr, "%s not available\n", alg);
        return 0;
    }
    slen = pqc_sig_max_signature_size(sig);
    pk = malloc(pqc_sig_public_key_size(sig));
    sk = malloc(pqc_sig_secret_key_size(sig));
    s = malloc(slen);
    ok = pk && sk && s
        && pqc_sig_keygen(sig, pk, sk) == PQC_OK
        && pqc_sig_sign(sig, s, &slen, msg, sizeof(msg), sk) == PQC_OK
        && pqc_sig_verify(sig, msg, sizeof(msg), s, slen, pk) == PQC_OK
        && pqc_sig_verify(sig, msg, sizeof(msg) - 1, s, slen, pk) != PQC_OK;
    free(pk); free(sk); free(s);
    pqc_sig_free(sig);
    return ok;
}

int main(void)
{
    int ok;

    if (pqc_init() != PQC_OK)
        return 1;
    printf("libpqc-dyber %s (headers %s)\n", pqc_version(), PQC_VERSION_STRING);
    ok = strcmp(pqc_version(), PQC_VERSION_STRING) == 0;
    if (!ok)
        fprintf(stderr, "library and header versions differ\n");
    ok = kem_roundtrip("ML-KEM-768") && ok;
    ok = sig_roundtrip("ML-DSA-65") && ok;
    printf("%d KEMs, %d signature algorithms; consumer test %s\n",
           pqc_kem_algorithm_count(), pqc_sig_algorithm_count(),
           ok ? "passed" : "FAILED");
    pqc_cleanup();
    return ok ? 0 : 1;
}
