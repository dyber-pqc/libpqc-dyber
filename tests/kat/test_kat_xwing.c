/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * X-Wing against the test vectors of draft-connolly-cfrg-xwing-kem-11
 * (Appendix C).
 *
 *   test_kat_xwing tests/kat/xwing_draft11.txt
 *
 * Vector source: https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt
 * (SHA-256 1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786),
 * extracted by tests/kat/tools/xwing_extract.py. The three vectors are
 * byte-identical to dconnolly/draft-connolly-cfrg-xwing-kem@984c2f7a93b8
 * spec/test-vectors.json (SHA-256 409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d).
 *
 * For each vector:
 *   - GenerateKeyPairDerand(seed) gives pk, and sk = seed;
 *   - EncapsulateDerand(pk, eseed) gives ct and ss;
 *   - Decapsulate(ct, sk) gives ss;
 *   - the registered "X-Wing" KEM, run through pqc_set_rng with the
 *     vector's seed and eseed, gives the same pk, ct and ss and draws
 *     exactly 32 bytes for key generation and 64 for encapsulation.
 * Then, with the first vector's key: a changed ML-KEM ciphertext or X25519
 * ciphertext changes the shared secret, and an encapsulation key that
 * fails the FIPS 203 modulus check is refused.
 *
 * Exits 77 if the vector file is missing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/hybrid/std_hybrid.h"

static int failures;

static void check(int ok, const char *what, int n)
{
    if (!ok) {
        failures++;
        printf("  FAIL  vector %d: %s\n", n, what);
    }
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes exactly want bytes of hex from *s; advances past one space. */
static int unhex(const char **s, uint8_t *out, size_t want)
{
    const char *p = *s;
    size_t i;
    for (i = 0; i < want; i++) {
        int hi = hexval(p[2 * i]), lo = hi < 0 ? -1 : hexval(p[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    p += 2 * want;
    if (*p == ' ') p++;
    *s = p;
    return 0;
}

/* Deterministic RNG: hands out exactly the bytes queued. */
static uint8_t rng_buf[64];
static size_t rng_len, rng_pos;
static int rng_overrun;

static pqc_status_t queued_rng(uint8_t *out, size_t len, void *ctx)
{
    (void)ctx;
    if (rng_pos + len > rng_len) {
        rng_overrun = 1;
        memset(out, 0, len);
        return PQC_ERROR_RNG_FAILED;
    }
    memcpy(out, rng_buf + rng_pos, len);
    rng_pos += len;
    return PQC_OK;
}

static void rng_queue(const uint8_t *b, size_t n)
{
    memcpy(rng_buf, b, n);
    rng_len = n;
    rng_pos = 0;
    rng_overrun = 0;
}

typedef struct {
    uint8_t seed[32], sk[32], pk[PQC_XWING_PK_BYTES], eseed[64];
    uint8_t ct[PQC_XWING_CT_BYTES], ss[32];
} vec_t;

static void run_vector(const vec_t *v, int n)
{
    uint8_t pk[PQC_XWING_PK_BYTES], sk[PQC_XWING_SK_BYTES];
    uint8_t ct[PQC_XWING_CT_BYTES], ss[32], ss2[32];
    PQC_KEM *kem;

    check(pqc_xwing_keygen_derand(pk, sk, v->seed) == PQC_OK,
          "keygen returns PQC_OK", n);
    check(memcmp(pk, v->pk, sizeof pk) == 0, "pk", n);
    check(memcmp(sk, v->sk, sizeof sk) == 0, "sk", n);

    check(pqc_xwing_encaps_derand(ct, ss, v->pk, v->eseed) == PQC_OK,
          "encaps returns PQC_OK", n);
    check(memcmp(ct, v->ct, sizeof ct) == 0, "ct", n);
    check(memcmp(ss, v->ss, sizeof ss) == 0, "ss (encaps)", n);

    check(pqc_xwing_decaps(ss2, v->ct, v->sk) == PQC_OK,
          "decaps returns PQC_OK", n);
    check(memcmp(ss2, v->ss, sizeof ss2) == 0, "ss (decaps)", n);

    /* The same through the public API and its randomness. */
    kem = pqc_kem_new(PQC_KEM_XWING);
    check(kem != NULL, "pqc_kem_new(\"X-Wing\")", n);
    if (!kem) return;
    check(pqc_kem_public_key_size(kem) == PQC_XWING_PK_BYTES &&
          pqc_kem_secret_key_size(kem) == PQC_XWING_SK_BYTES &&
          pqc_kem_ciphertext_size(kem) == PQC_XWING_CT_BYTES &&
          pqc_kem_shared_secret_size(kem) == PQC_XWING_SS_BYTES,
          "sizes (section 5.1)", n);

    pqc_set_rng(queued_rng, NULL);
    rng_queue(v->seed, 32);
    memset(pk, 0, sizeof pk);
    check(pqc_kem_keygen(kem, pk, sk) == PQC_OK && !rng_overrun &&
          rng_pos == 32, "pqc_kem_keygen draws the 32-byte seed", n);
    check(memcmp(pk, v->pk, sizeof pk) == 0 &&
          memcmp(sk, v->sk, sizeof sk) == 0, "pqc_kem_keygen pk, sk", n);

    rng_queue(v->eseed, 64);
    check(pqc_kem_encaps(kem, ct, ss, v->pk) == PQC_OK && !rng_overrun &&
          rng_pos == 64, "pqc_kem_encaps draws the 64-byte eseed", n);
    pqc_set_rng(NULL, NULL);
    check(memcmp(ct, v->ct, sizeof ct) == 0 &&
          memcmp(ss, v->ss, sizeof ss) == 0, "pqc_kem_encaps ct, ss", n);

    check(pqc_kem_decaps(kem, ss2, v->ct, v->sk) == PQC_OK &&
          memcmp(ss2, v->ss, sizeof ss2) == 0, "pqc_kem_decaps ss", n);
    pqc_kem_free(kem);
}

static void run_negative(const vec_t *v)
{
    uint8_t ct[PQC_XWING_CT_BYTES], pk[PQC_XWING_PK_BYTES], ss[32];

    /* ML-KEM part changed: implicit rejection gives another secret. */
    memcpy(ct, v->ct, sizeof ct);
    ct[100] ^= 0x01;
    check(pqc_xwing_decaps(ss, ct, v->sk) == PQC_OK &&
          memcmp(ss, v->ss, sizeof ss) != 0, "changed ct_M changes ss", 0);

    /* X25519 part changed: the combiner hashes ct_X. */
    memcpy(ct, v->ct, sizeof ct);
    ct[PQC_XWING_CT_BYTES - 1] ^= 0x01;
    check(pqc_xwing_decaps(ss, ct, v->sk) == PQC_OK &&
          memcmp(ss, v->ss, sizeof ss) != 0, "changed ct_X changes ss", 0);

    /* An ek coefficient >= q must be refused (FIPS 203 7.2, section 4). */
    memcpy(pk, v->pk, sizeof pk);
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    check(pqc_xwing_encaps_derand(ct, ss, pk, v->eseed) ==
          PQC_ERROR_INVALID_KEY, "encaps refuses an ek that fails 7.2", 0);
}

int main(int argc, char **argv)
{
    static char line[16384];
    vec_t *v = malloc(sizeof(vec_t)), *first = malloc(sizeof(vec_t));
    FILE *f;
    int n = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: %s xwing_draft11.txt\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "r");
    if (!f) {
        printf("SKIP: %s not found\n", argv[1]);
        return 77;
    }
    if (!v || !first) return 1;
    pqc_init();
    printf("X-Wing (draft-connolly-cfrg-xwing-kem-11) known-answer tests\n");

    while (fgets(line, sizeof line, f)) {
        const char *p = line;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (unhex(&p, v->seed, 32) || unhex(&p, v->sk, 32) ||
            unhex(&p, v->pk, sizeof v->pk) || unhex(&p, v->eseed, 64) ||
            unhex(&p, v->ct, sizeof v->ct) || unhex(&p, v->ss, 32)) {
            printf("  FAIL  parse error in vector %d\n", n + 1);
            failures++;
            break;
        }
        n++;
        if (n == 1) memcpy(first, v, sizeof *v);
        run_vector(v, n);
    }
    fclose(f);

    if (n != 3) {
        printf("  FAIL  expected 3 vectors, read %d\n", n);
        failures++;
    } else {
        run_negative(first);
    }

    printf("%d vectors, %s\n", n, failures ? "FAILED" : "all passed");
    free(v);
    free(first);
    pqc_cleanup();
    return failures ? 1 : 0;
}
