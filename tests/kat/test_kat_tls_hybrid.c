/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The TLS 1.3 hybrid groups X25519MLKEM768 and SecP256r1MLKEM768 of
 * RFC 10024 (published from draft-ietf-tls-ecdhe-mlkem-05).
 *
 *   test_kat_tls_hybrid tests/kat/mlkem_acvp.txt tests/kat/wycheproof
 *
 * RFC 10024 publishes no test vectors: a hybrid share is the plain
 * concatenation of an ML-KEM value and an ECDH value, and the shared
 * secret the concatenation of their secrets. So the vectors here are
 * built from published vectors for the two halves, which pins down the
 * layout (order, sizes, point encoding) and both computations:
 *
 *   ML-KEM-768  NIST ACVP, tests/kat/mlkem_acvp.txt
 *               (usnistgov/ACVP-Server@975de31e, see that file's header):
 *               keyGen (d, z -> ek, dk), encapsulation (ek, m -> c, K)
 *               and decapsulation (dk, c -> K) vectors.
 *   X25519      RFC 7748 section 6.1 (Alice and Bob), and every case of
 *               Wycheproof x25519_test.json (tests/kat/wycheproof).
 *   P-256 ECDH  NIST CAVP KAS ECC CDH primitive, P-256 COUNT = 0, and
 *               every uncompressed-point case of Wycheproof
 *               ecdh_secp256r1_ecpoint_test.json.
 *
 * For X25519MLKEM768 (client share ek || x25519, server share
 * ct || x25519, secret K || x25519 secret):
 *   keygen  every ACVP keyGen vector with Alice's key: pk[0:1184] = ek,
 *           pk[1184:] = Alice's public key, sk[0:2400] = dk.
 *   encaps  every ACVP encapsulation vector, the client's X25519 share
 *           Alice's, the server's key Bob's: ct = c || Bob's public key,
 *           ss = K || RFC 7748 shared secret.
 *   decaps  every Wycheproof X25519 case, paired in turn with the ACVP
 *           decapsulation vectors: sk = dk || private, ct = c || public;
 *           ss = K || shared, or an error when the X25519 secret is all
 *           zero (RFC 8446 section 7.4.2; RFC 10024 section 4.3).
 * For SecP256r1MLKEM768 (client share point || ek, server share
 * point || ct, secret x || K), likewise with the CAVP vector for keygen
 * and encaps, and every Wycheproof case with an uncompressed point for
 * decaps (invalid points must be refused).
 *
 * Plus, for both groups: the server refuses a client ek that fails the
 * FIPS 203 modulus check, and an invalid client ECDH share; and the
 * registered KEMs return the same values as the derandomised functions
 * when fed the same randomness through pqc_set_rng.
 *
 * Exits 77 if a vector file is missing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "core/hybrid/std_hybrid.h"

#define EK 1184
#define DK 2400
#define CT 1088

static int failures, checks;

static void check(int ok, const char *group, const char *what, long tc)
{
    checks++;
    if (!ok) {
        failures++;
        if (failures <= 40)
            printf("  FAIL  %s case %ld: %s\n", group, tc, what);
    }
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Hex token into a new buffer. */
static uint8_t *unhex(const char *s, size_t *len)
{
    size_t n = strlen(s), i;
    uint8_t *b;
    if (n % 2) return NULL;
    b = malloc(n / 2 ? n / 2 : 1);
    if (!b) return NULL;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

static void unhex_fixed(uint8_t *out, size_t len, const char *s)
{
    size_t n = 0;
    uint8_t *b = unhex(s, &n);
    if (!b || n != len) {
        fprintf(stderr, "bad constant\n");
        exit(1);
    }
    memcpy(out, b, len);
    free(b);
}

static int same_sha256(const uint8_t *data, size_t len, const uint8_t want[32])
{
    uint8_t d[32];
    pqc_sha256(d, data, len);
    return memcmp(d, want, 32) == 0;
}

/* ------------------------------------------------------------------ */
/* Vector storage                                                       */
/* ------------------------------------------------------------------ */

#define MAXF 5
typedef struct {
    long tc;
    char result[16];
    uint8_t *f[MAXF];
    size_t len[MAXF];
} rec_t;

typedef struct {
    rec_t *v;
    int n, cap;
} list_t;

static void list_add(list_t *l, const rec_t *r)
{
    if (l->n == l->cap) {
        l->cap = l->cap ? 2 * l->cap : 32;
        l->v = realloc(l->v, (size_t)l->cap * sizeof(rec_t));
        if (!l->v) { fprintf(stderr, "out of memory\n"); exit(1); }
    }
    l->v[l->n++] = *r;
}

static void list_free(list_t *l)
{
    int i, k;
    for (i = 0; i < l->n; i++)
        for (k = 0; k < MAXF; k++)
            free(l->v[i].f[k]);
    free(l->v);
}

static char line[65536];

/* mlkem_acvp.txt: "<kind> 768 <tcId> <fields...>" for kind keygen, encap,
 * decap (see tests/kat/tools/acvp_mlkem_to_kat.py). */
static int load_acvp(const char *path, list_t *kg, list_t *en, list_t *de)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) {
        char *tok[8];
        int nt = 0, k;
        rec_t r;
        list_t *dst;
        char *p = strtok(line, " \r\n");
        while (p && nt < 8) { tok[nt++] = p; p = strtok(NULL, " \r\n"); }
        if (nt < 5 || tok[0][0] == '#' || strcmp(tok[1], "768") != 0)
            continue;
        if (strcmp(tok[0], "keygen") == 0 && nt == 7) dst = kg;
        else if (strcmp(tok[0], "encap") == 0 && nt == 7) dst = en;
        else if (strcmp(tok[0], "decap") == 0 && nt == 6) dst = de;
        else continue;
        memset(&r, 0, sizeof r);
        r.tc = strtol(tok[2], NULL, 10);
        for (k = 3; k < nt; k++) {
            r.f[k - 3] = unhex(tok[k], &r.len[k - 3]);
            if (!r.f[k - 3]) { fclose(f); return -2; }
        }
        list_add(dst, &r);
    }
    fclose(f);
    return 0;
}

/* Wycheproof extract: "<tcId> <result> <private> <public> <shared>". */
static int load_wycheproof(const char *dir, const char *name, list_t *l)
{
    char path[1024];
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) {
        char *tok[6];
        int nt = 0, k;
        rec_t r;
        char *p;
        if (line[0] == '#') continue;
        p = strtok(line, " \r\n");
        while (p && nt < 6) { tok[nt++] = p; p = strtok(NULL, " \r\n"); }
        if (nt != 5) continue;
        memset(&r, 0, sizeof r);
        r.tc = strtol(tok[0], NULL, 10);
        snprintf(r.result, sizeof r.result, "%s", tok[1]);
        for (k = 0; k < 3; k++) {
            /* "-" is an empty value (wycheproof_extract.py) */
            r.f[k] = unhex(strcmp(tok[2 + k], "-") == 0 ? "" : tok[2 + k],
                           &r.len[k]);
            if (!r.f[k]) { fclose(f); return -2; }
        }
        list_add(l, &r);
    }
    fclose(f);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Fixed classical vectors                                              */
/* ------------------------------------------------------------------ */

/* RFC 7748 section 6.1 */
static uint8_t alice_sk[32], alice_pk[32], bob_sk[32], bob_pk[32], x_shared[32];
/* NIST CAVP KAS ECC CDH primitive, P-256, COUNT = 0 */
static uint8_t cavp_d[32], cavp_qiut[65], cavp_qcavs[65], cavp_z[32];

static void load_constants(void)
{
    unhex_fixed(alice_sk, 32, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    unhex_fixed(alice_pk, 32, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    unhex_fixed(bob_sk, 32, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    unhex_fixed(bob_pk, 32, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    unhex_fixed(x_shared, 32, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    unhex_fixed(cavp_d, 32, "7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
    unhex_fixed(cavp_qiut, 65, "04"
        "ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b230"
        "28af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141");
    unhex_fixed(cavp_qcavs, 65, "04"
        "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287"
        "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac");
    unhex_fixed(cavp_z, 32, "46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b");
}

static int all_zero(const uint8_t *b, size_t n)
{
    uint8_t z = 0;
    size_t i;
    for (i = 0; i < n; i++) z |= b[i];
    return z == 0;
}

/* ------------------------------------------------------------------ */
/* Deterministic RNG for the registered-KEM checks                      */
/* ------------------------------------------------------------------ */

static uint8_t rng_buf[256];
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

static void rng_queue2(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    memcpy(rng_buf, a, al);
    memcpy(rng_buf + al, b, bl);
    rng_len = al + bl;
    rng_pos = 0;
    rng_overrun = 0;
}

/* ------------------------------------------------------------------ */
/* X25519MLKEM768                                                       */
/* ------------------------------------------------------------------ */

static void test_x25519mlkem768(const list_t *kg, const list_t *en,
                                const list_t *de, const list_t *wx)
{
    static const char *G = "X25519MLKEM768";
    uint8_t *pk = malloc(PQC_X25519MLKEM768_PK_BYTES);
    uint8_t *sk = malloc(PQC_X25519MLKEM768_SK_BYTES);
    uint8_t *ct = malloc(PQC_X25519MLKEM768_CT_BYTES);
    uint8_t ss[64], want[64], coins[64];
    PQC_KEM *kem = pqc_kem_new(PQC_KEM_X25519MLKEM768);
    int i, zero_cases = 0;

    printf("X25519MLKEM768 (RFC 10024, 0x11EC)\n");
    if (!pk || !sk || !ct) { check(0, G, "malloc", 0); goto out; }
    check(kem != NULL, G, "pqc_kem_new", 0);
    if (kem)
        check(pqc_kem_public_key_size(kem) == 1216 &&
              pqc_kem_ciphertext_size(kem) == 1120 &&
              pqc_kem_shared_secret_size(kem) == 64,
              G, "share sizes 1216 / 1120 and a 64-byte secret (4.1-4.3)", 0);

    /* keygen: client share = ek || X25519 public */
    for (i = 0; i < kg->n; i++) {
        const rec_t *r = &kg->v[i];       /* d z H(ek) H(dk) */
        memcpy(coins, r->f[0], 32);
        memcpy(coins + 32, r->f[1], 32);
        check(pqc_x25519mlkem768_keygen_derand(pk, sk, coins, alice_sk) == PQC_OK,
              G, "keygen returns PQC_OK", r->tc);
        check(same_sha256(pk, EK, r->f[2]), G, "client share starts with ek", r->tc);
        check(memcmp(pk + EK, alice_pk, 32) == 0, G,
              "client share ends with the X25519 public key", r->tc);
        check(same_sha256(sk, DK, r->f[3]), G, "sk starts with dk", r->tc);
        check(memcmp(sk + DK, alice_sk, 32) == 0, G, "sk ends with the X25519 key", r->tc);

        /* The registered KEM: draws d || z, then the X25519 key. */
        if (kem && i == 0) {
            uint8_t *pk2 = malloc(PQC_X25519MLKEM768_PK_BYTES);
            uint8_t *sk2 = malloc(PQC_X25519MLKEM768_SK_BYTES);
            pqc_set_rng(queued_rng, NULL);
            rng_queue2(coins, 64, alice_sk, 32);
            check(pk2 && sk2 && pqc_kem_keygen(kem, pk2, sk2) == PQC_OK &&
                  !rng_overrun && rng_pos == 96 &&
                  memcmp(pk2, pk, PQC_X25519MLKEM768_PK_BYTES) == 0 &&
                  memcmp(sk2, sk, PQC_X25519MLKEM768_SK_BYTES) == 0,
                  G, "pqc_kem_keygen matches keygen_derand", r->tc);
            pqc_set_rng(NULL, NULL);
            free(pk2); free(sk2);
        }
    }

    /* encaps: server share = ct || X25519 public; ss = K || X25519 secret */
    for (i = 0; i < en->n; i++) {
        const rec_t *r = &en->v[i];       /* ek m H(c) K */
        memcpy(pk, r->f[0], EK);
        memcpy(pk + EK, alice_pk, 32);
        check(pqc_x25519mlkem768_encaps_derand(ct, ss, pk, r->f[1], bob_sk) == PQC_OK,
              G, "encaps returns PQC_OK", r->tc);
        check(same_sha256(ct, CT, r->f[2]), G, "server share starts with c", r->tc);
        check(memcmp(ct + CT, bob_pk, 32) == 0, G,
              "server share ends with the X25519 public key", r->tc);
        memcpy(want, r->f[3], 32);
        memcpy(want + 32, x_shared, 32);
        check(memcmp(ss, want, 64) == 0, G, "ss = K || X25519 secret", r->tc);

        if (kem && i == 0) {
            uint8_t *ct2 = malloc(PQC_X25519MLKEM768_CT_BYTES), ss2[64];
            pqc_set_rng(queued_rng, NULL);
            rng_queue2(r->f[1], 32, bob_sk, 32);
            check(ct2 && pqc_kem_encaps(kem, ct2, ss2, pk) == PQC_OK &&
                  !rng_overrun && rng_pos == 64 &&
                  memcmp(ct2, ct, PQC_X25519MLKEM768_CT_BYTES) == 0 &&
                  memcmp(ss2, ss, 64) == 0,
                  G, "pqc_kem_encaps matches encaps_derand", r->tc);
            pqc_set_rng(NULL, NULL);
            free(ct2);
        }
    }

    /* The server checks the client's ek (FIPS 203 7.2) and X25519 share. */
    if (en->n) {
        memcpy(pk, en->v[0].f[0], EK);
        memcpy(pk + EK, alice_pk, 32);
        pk[0] = 0xff; pk[1] |= 0x0f;      /* a coefficient of 4095 >= q */
        check(pqc_x25519mlkem768_encaps_derand(ct, ss, pk, en->v[0].f[1],
                                               bob_sk) == PQC_ERROR_INVALID_KEY,
              G, "server refuses an ek that fails the modulus check", 0);
        memcpy(pk, en->v[0].f[0], EK);
        memset(pk + EK, 0, 32);           /* u = 0: all-zero X25519 secret */
        check(pqc_x25519mlkem768_encaps_derand(ct, ss, pk, en->v[0].f[1],
                                               bob_sk) == PQC_ERROR_INVALID_KEY &&
              all_zero(ss, 64),
              G, "server refuses a low-order X25519 share", 0);
    }

    /* decaps: every Wycheproof X25519 case, over the ACVP decap vectors */
    for (i = 0; de->n && i < wx->n; i++) {
        const rec_t *w = &wx->v[i];       /* private public shared */
        const rec_t *d = &de->v[i % de->n];   /* dk c K */
        pqc_status_t rc;
        if (w->len[0] != 32 || w->len[1] != 32 || w->len[2] != 32) {
            check(0, G, "unexpected Wycheproof X25519 field size", w->tc);
            continue;
        }
        memcpy(sk, d->f[0], DK);
        memcpy(sk + DK, w->f[0], 32);
        memcpy(ct, d->f[1], CT);
        memcpy(ct + CT, w->f[1], 32);
        memset(ss, 0xaa, sizeof ss);
        rc = pqc_x25519mlkem768_decaps(ss, ct, sk);
        if (all_zero(w->f[2], 32)) {
            zero_cases++;
            check(rc == PQC_ERROR_DECAPSULATION_FAILED && all_zero(ss, 64), G,
                  "all-zero X25519 secret refused, output zeroed", w->tc);
        } else {
            memcpy(want, d->f[2], 32);
            memcpy(want + 32, w->f[2], 32);
            check(rc == PQC_OK && memcmp(ss, want, 64) == 0, G,
                  "decaps: ss = K || X25519 secret", w->tc);
        }
    }
    printf("  keygen %d, encaps %d, decaps %d (%d with an all-zero X25519 "
           "secret)\n", kg->n, en->n, wx->n, zero_cases);

out:
    pqc_kem_free(kem);
    free(pk); free(sk); free(ct);
}

/* ------------------------------------------------------------------ */
/* SecP256r1MLKEM768                                                    */
/* ------------------------------------------------------------------ */

static void test_secp256r1mlkem768(const list_t *kg, const list_t *en,
                                   const list_t *de, const list_t *we)
{
    static const char *G = "SecP256r1MLKEM768";
    uint8_t *pk = malloc(PQC_SECP256R1MLKEM768_PK_BYTES);
    uint8_t *sk = malloc(PQC_SECP256R1MLKEM768_SK_BYTES);
    uint8_t *ct = malloc(PQC_SECP256R1MLKEM768_CT_BYTES);
    uint8_t ss[64], want[64], coins[64];
    PQC_KEM *kem = pqc_kem_new(PQC_KEM_SECP256R1MLKEM768);
    int i, run = 0, refused = 0, skipped = 0;

    printf("SecP256r1MLKEM768 (RFC 10024, 0x11EB)\n");
    if (!pk || !sk || !ct) { check(0, G, "malloc", 0); goto out; }
    check(kem != NULL, G, "pqc_kem_new", 0);
    if (kem)
        check(pqc_kem_public_key_size(kem) == 1249 &&
              pqc_kem_ciphertext_size(kem) == 1153 &&
              pqc_kem_shared_secret_size(kem) == 64,
              G, "share sizes 1249 / 1153 and a 64-byte secret (4.1-4.3)", 0);

    /* keygen: client share = point || ek */
    for (i = 0; i < kg->n; i++) {
        const rec_t *r = &kg->v[i];
        memcpy(coins, r->f[0], 32);
        memcpy(coins + 32, r->f[1], 32);
        check(pqc_secp256r1mlkem768_keygen_derand(pk, sk, cavp_d, coins) == PQC_OK,
              G, "keygen returns PQC_OK", r->tc);
        check(memcmp(pk, cavp_qiut, 65) == 0, G,
              "client share starts with the uncompressed point", r->tc);
        check(same_sha256(pk + 65, EK, r->f[2]), G, "client share ends with ek", r->tc);
        check(memcmp(sk, cavp_d, 32) == 0, G, "sk starts with the scalar", r->tc);
        check(same_sha256(sk + 32, DK, r->f[3]), G, "sk ends with dk", r->tc);
    }

    /* encaps: server share = point || ct; ss = x || K */
    for (i = 0; i < en->n; i++) {
        const rec_t *r = &en->v[i];
        memcpy(pk, cavp_qcavs, 65);
        memcpy(pk + 65, r->f[0], EK);
        check(pqc_secp256r1mlkem768_encaps_derand(ct, ss, pk, cavp_d, r->f[1]) == PQC_OK,
              G, "encaps returns PQC_OK", r->tc);
        check(memcmp(ct, cavp_qiut, 65) == 0, G,
              "server share starts with the uncompressed point", r->tc);
        check(same_sha256(ct + 65, CT, r->f[2]), G, "server share ends with c", r->tc);
        memcpy(want, cavp_z, 32);
        memcpy(want + 32, r->f[3], 32);
        check(memcmp(ss, want, 64) == 0, G, "ss = ECDH x || K", r->tc);

        if (kem && i == 0) {
            uint8_t *ct2 = malloc(PQC_SECP256R1MLKEM768_CT_BYTES), ss2[64];
            pqc_set_rng(queued_rng, NULL);
            rng_queue2(cavp_d, 32, r->f[1], 32);
            check(ct2 && pqc_kem_encaps(kem, ct2, ss2, pk) == PQC_OK &&
                  !rng_overrun && rng_pos == 64 &&
                  memcmp(ct2, ct, PQC_SECP256R1MLKEM768_CT_BYTES) == 0 &&
                  memcmp(ss2, ss, 64) == 0,
                  G, "pqc_kem_encaps matches encaps_derand", r->tc);
            pqc_set_rng(NULL, NULL);
            free(ct2);
        }
    }

    if (en->n) {
        memcpy(pk, cavp_qcavs, 65);
        memcpy(pk + 65, en->v[0].f[0], EK);
        pk[65] = 0xff; pk[66] |= 0x0f;
        check(pqc_secp256r1mlkem768_encaps_derand(ct, ss, pk, cavp_d,
                                                  en->v[0].f[1]) == PQC_ERROR_INVALID_KEY,
              G, "server refuses an ek that fails the modulus check", 0);
        memcpy(pk + 65, en->v[0].f[0], EK);
        pk[64] ^= 0x01;                   /* point off the curve */
        check(pqc_secp256r1mlkem768_encaps_derand(ct, ss, pk, cavp_d,
                                                  en->v[0].f[1]) == PQC_ERROR_INVALID_KEY &&
              all_zero(ss, 64),
              G, "server refuses a point off the curve", 0);
        pk[64] ^= 0x01;
        pk[0] = 0x03;                     /* not uncompressed */
        check(pqc_secp256r1mlkem768_encaps_derand(ct, ss, pk, cavp_d,
                                                  en->v[0].f[1]) == PQC_ERROR_INVALID_KEY,
              G, "server refuses a share that is not an uncompressed point", 0);
    }

    /* decaps: every Wycheproof case with an uncompressed point */
    for (i = 0; de->n && i < we->n; i++) {
        const rec_t *w = &we->v[i];       /* private public(ecpoint) shared */
        const rec_t *d = &de->v[i % de->n];
        const uint8_t *dsc = w->f[0];
        size_t dlen = w->len[0];
        pqc_status_t rc;
        while (dlen > 32 && dsc[0] == 0) { dsc++; dlen--; }
        if (dlen > 32 || w->len[1] != 65) {
            skipped++;                    /* not an RFC 10024 share */
            continue;
        }
        memset(sk, 0, 32);
        memcpy(sk + (32 - dlen), dsc, dlen);
        memcpy(sk + 32, d->f[0], DK);
        memcpy(ct, w->f[1], 65);
        memcpy(ct + 65, d->f[1], CT);
        memset(ss, 0xaa, sizeof ss);
        rc = pqc_secp256r1mlkem768_decaps(ss, ct, sk);
        run++;
        if (strcmp(w->result, "invalid") == 0) {
            refused++;
            check(rc == PQC_ERROR_DECAPSULATION_FAILED && all_zero(ss, 64), G,
                  "invalid point refused, output zeroed", w->tc);
        } else {
            memcpy(want, w->f[2], 32);
            memcpy(want + 32, d->f[2], 32);
            check(w->len[2] == 32 && rc == PQC_OK && memcmp(ss, want, 64) == 0,
                  G, "decaps: ss = ECDH x || K", w->tc);
        }
    }
    printf("  keygen %d, encaps %d, decaps %d (%d invalid points refused; "
           "%d cases without an uncompressed point skipped)\n",
           kg->n, en->n, run, refused, skipped);

out:
    pqc_kem_free(kem);
    free(pk); free(sk); free(ct);
}

int main(int argc, char **argv)
{
    list_t kg = {0}, en = {0}, de = {0}, wx = {0}, we = {0};

    if (argc < 3) {
        fprintf(stderr, "usage: %s mlkem_acvp.txt wycheproof-dir\n", argv[0]);
        return 2;
    }
    {
        int a = load_acvp(argv[1], &kg, &en, &de);
        int b = load_wycheproof(argv[2], "x25519.txt", &wx);
        int c = load_wycheproof(argv[2], "ecdh_p256_ecpoint.txt", &we);
        if (a == -1 || b == -1 || c == -1) {
            printf("SKIP: vector files not found\n");
            return 77;
        }
        if (a || b || c) {
            printf("FAIL: parse error in a vector file\n");
            return 1;
        }
    }
    /* Every case of the pinned files: 25 + 25 + 10 ML-KEM-768 vectors,
     * 518 X25519 and 355 ECDH Wycheproof cases. */
    if (kg.n != 25 || en.n != 25 || de.n != 10 || wx.n != 518 || we.n != 355) {
        printf("FAIL: missing vectors (keygen %d, encap %d, decap %d, "
               "x25519 %d, ecdh %d)\n", kg.n, en.n, de.n, wx.n, we.n);
        return 1;
    }

    pqc_init();
    load_constants();
    printf("RFC 10024 TLS 1.3 hybrid groups, from ACVP ML-KEM-768, RFC 7748, "
           "NIST CAVP and Wycheproof vectors\n");
    test_x25519mlkem768(&kg, &en, &de, &wx);
    test_secp256r1mlkem768(&kg, &en, &de, &we);

    printf("%d checks, %d failed\n", checks, failures);
    list_free(&kg); list_free(&en); list_free(&de);
    list_free(&wx); list_free(&we);
    pqc_cleanup();
    return failures ? 1 : 0;
}
