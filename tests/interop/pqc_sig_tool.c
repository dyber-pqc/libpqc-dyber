/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Minimal command-line front end to the public signature API, used by
 * tests/interop/openssl_interop.py to exchange keys and signatures with an
 * independent implementation. Not installed.
 *
 *   pqc_sig_tool keygen ALG PK_OUT SK_OUT
 *   pqc_sig_tool sign   ALG SK_IN  MSG_IN CTX_HEX SIG_OUT
 *   pqc_sig_tool verify ALG PK_IN  MSG_IN CTX_HEX SIG_IN
 *
 * The same with keys as DER SubjectPublicKeyInfo / PKCS#8
 * (include/pqc/encoding.h); FORMAT is seed, expanded or both:
 *
 *   pqc_sig_tool keygen-der ALG FORMAT SPKI_OUT PKCS8_OUT
 *   pqc_sig_tool sign-der   PKCS8_IN MSG_IN CTX_HEX SIG_OUT
 *   pqc_sig_tool verify-der SPKI_IN  MSG_IN CTX_HEX SIG_IN
 *   pqc_sig_tool info       PKCS8_IN       prints "ALG FORMAT"
 *
 * CTX_HEX is the context string in hex; "-" means empty. verify exits 0 if
 * the signature is valid, 1 if not, 2 on usage or I/O error.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "interop_io.h"

static int parse_hex(const char *hex, unsigned char *out, size_t *outlen)
{
    size_t n, i;

    if (strcmp(hex, "-") == 0) { *outlen = 0; return 0; }
    n = strlen(hex);
    if (n % 2 || n / 2 > 256) return -1;
    for (i = 0; i < n / 2; i++) {
        unsigned int b;
        if (sscanf(hex + 2 * i, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    *outlen = n / 2;
    return 0;
}

/*
 * The DER commands. The algorithm comes from the key file, so the key
 * is decoded before the context is made.
 */
static int der_main(int argc, char **argv)
{
    const char *cmd = argv[1], *alg = NULL;
    unsigned char *der = NULL, *key = NULL, *msg = NULL, *s = NULL;
    unsigned char ctx[256];
    size_t dl = 0, kl = 0, ml = 0, cl = 0;
    pqc_privkey_format_t fmt = PQC_PRIVKEY_EXPANDED;
    pqc_status_t st = PQC_OK;
    PQC_SIG *sig = NULL;
    int rc = 2;

    if (strcmp(cmd, "keygen-der") == 0 && argc == 6) {
        size_t pkl, skl, seedl;
        fmt = parse_format(argv[3]);
        sig = pqc_sig_new(argv[2]);
        if (!sig) {
            fprintf(stderr, "algorithm not available in this build: %s\n", argv[2]);
            return 3;
        }
        if (!fmt) goto out;
        pkl = pqc_sig_public_key_size(sig);
        skl = pqc_sig_secret_key_size(sig);
        seedl = pqc_sig_seed_size(sig);
        key = malloc(skl);
        der = malloc(pkl);
        if (!key || !der || seedl == 0 || seedl > 96) goto out;
        s = malloc(seedl);
        if (!s || pqc_randombytes(s, seedl) != PQC_OK ||
            (st = pqc_sig_keygen_from_seed(sig, der, key, s, seedl)) != PQC_OK) {
            rc = 1;
            goto out;
        }
        /* SLH-DSA has no seed form: its expanded key holds the seeds. */
        if (write_der_keys(argv[2], fmt,
                           fmt == PQC_PRIVKEY_EXPANDED ? NULL : s,
                           fmt == PQC_PRIVKEY_EXPANDED ? 0 : seedl,
                           der, pkl, key, skl, argv[4], argv[5]) == 0)
            rc = 0;
        else
            rc = 1;
        goto out;
    }

    if (strcmp(cmd, "info") == 0 && argc == 3) {
        der = read_file(argv[2], &dl);
        if (!der) goto out;
        st = pqc_pkcs8_decode(der, dl, &alg, &fmt, NULL, NULL, NULL, NULL,
                              NULL, NULL);
        if (st == PQC_OK) {
            printf("%s %s\n", alg, format_name(fmt));
            rc = 0;
        } else {
            rc = 1;
        }
        goto out;
    }

    if (argc != 6) goto out;
    der = read_file(argv[2], &dl);
    msg = read_file(argv[3], &ml);
    if (!der || !msg || parse_hex(argv[4], ctx, &cl) != 0) goto out;

    if (strcmp(cmd, "sign-der") == 0) {
        st = pqc_pkcs8_decode(der, dl, &alg, &fmt, NULL, NULL, NULL, &kl,
                              NULL, NULL);
        if (st == PQC_OK) {
            key = malloc(kl);
            st = pqc_pkcs8_decode(der, dl, &alg, &fmt, NULL, NULL, key, &kl,
                                  NULL, NULL);
        }
    } else {
        st = pqc_spki_decode(der, dl, &alg, NULL, &kl);
        if (st == PQC_OK) {
            key = malloc(kl);
            st = pqc_spki_decode(der, dl, &alg, key, &kl);
        }
    }
    if (st != PQC_OK) {
        fprintf(stderr, "%s: key rejected: %s\n", cmd, pqc_status_string(st));
        rc = 1;
        goto out;
    }
    sig = pqc_sig_new(alg);
    if (!sig) {
        fprintf(stderr, "algorithm not available in this build: %s\n", alg);
        rc = 3;
        goto out;
    }
    if (strcmp(cmd, "sign-der") == 0) {
        size_t siglen = 0;
        s = malloc(pqc_sig_max_signature_size(sig));
        st = s ? pqc_sig_sign_ctx(sig, s, &siglen, msg, ml, ctx, cl, key)
               : PQC_ERROR_ALLOC;
        if (st == PQC_OK && write_file(argv[5], s, siglen) == 0)
            rc = 0;
        else
            fprintf(stderr, "sign failed: %d\n", (int)st);
    } else {
        size_t siglen;
        s = read_file(argv[5], &siglen);
        if (s)
            rc = pqc_sig_verify_ctx(sig, msg, ml, ctx, cl, s, siglen, key)
                     == PQC_OK ? 0 : 1;
    }

out:
    free(der); free(key); free(msg); free(s);
    pqc_sig_free(sig);
    return rc;
}

int main(int argc, char **argv)
{
    PQC_SIG *sig;
    int rc = 2;

    if (argc < 3) {
        fprintf(stderr, "usage: see source\n");
        return 2;
    }
    if (pqc_init() != PQC_OK) return 2;
    if (strcmp(argv[1], "keygen-der") == 0 || strcmp(argv[1], "sign-der") == 0 ||
        strcmp(argv[1], "verify-der") == 0 || strcmp(argv[1], "info") == 0)
        return der_main(argc, argv);
    if (argc < 5) {
        fprintf(stderr, "usage: see source\n");
        return 2;
    }
    sig = pqc_sig_new(argv[2]);
    if (!sig) {
        /* Exit 3 = not in this build (e.g. a minimal build), which the
         * interop script reports as a skip rather than a failure. */
        fprintf(stderr, "algorithm not available in this build: %s\n", argv[2]);
        return 3;
    }

    if (strcmp(argv[1], "keygen") == 0 && argc == 5) {
        unsigned char *pk = malloc(pqc_sig_public_key_size(sig));
        unsigned char *sk = malloc(pqc_sig_secret_key_size(sig));
        if (pk && sk && pqc_sig_keygen(sig, pk, sk) == PQC_OK &&
            write_file(argv[3], pk, pqc_sig_public_key_size(sig)) == 0 &&
            write_file(argv[4], sk, pqc_sig_secret_key_size(sig)) == 0)
            rc = 0;
        free(pk);
        free(sk);
    } else if ((strcmp(argv[1], "sign") == 0 ||
                strcmp(argv[1], "verify") == 0) && argc == 7) {
        unsigned char ctx[256];
        size_t ctxlen, keylen, msglen, siglen;
        unsigned char *key = read_file(argv[3], &keylen);
        unsigned char *msg = read_file(argv[4], &msglen);

        if (!key || !msg || parse_hex(argv[5], ctx, &ctxlen) != 0) {
            fprintf(stderr, "bad input\n");
        } else if (argv[1][0] == 's') {
            unsigned char *s = malloc(pqc_sig_max_signature_size(sig));
            pqc_status_t st;
            siglen = 0;
            st = s ? pqc_sig_sign_ctx(sig, s, &siglen, msg, msglen,
                                      ctx, ctxlen, key) : PQC_ERROR_ALLOC;
            if (st == PQC_OK && write_file(argv[6], s, siglen) == 0)
                rc = 0;
            else
                fprintf(stderr, "sign failed: %d\n", (int)st);
            free(s);
        } else {
            unsigned char *s = read_file(argv[6], &siglen);
            if (s) {
                pqc_status_t st = pqc_sig_verify_ctx(sig, msg, msglen,
                                                     ctx, ctxlen,
                                                     s, siglen, key);
                rc = (st == PQC_OK) ? 0 : 1;
                free(s);
            }
        }
        free(key);
        free(msg);
    }

    pqc_sig_free(sig);
    return rc;
}
