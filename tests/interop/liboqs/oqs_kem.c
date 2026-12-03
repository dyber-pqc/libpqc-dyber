/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The liboqs side of tests/interop/mlkem_peer_interop.py: a thin
 * command-line wrapper around liboqs's ML-KEM (OQS_KEM_*, liboqs >= 0.12
 * for OQS_KEM_keypair_derand). Built against liboqs only -- not libpqc --
 * by .github/workflows/interop.yml. Keys and ciphertexts are raw FIPS 203
 * byte strings; a private key is passed as its 64-byte seed d || z and
 * expanded with OQS_KEM_keypair_derand().
 *
 *   oqs_kem keygen ALG SEED_OUT PK_OUT
 *   oqs_kem pk     ALG SEED_IN  PK_OUT
 *   oqs_kem encaps ALG PK_IN    CT_OUT SS_OUT
 *   oqs_kem decaps ALG SEED_IN  CT_IN  SS_OUT
 *
 * Exit 0 on success, 1 if liboqs rejects an input, 2 on usage or I/O error.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>

static unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long sz;

    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc(sz > 0 ? (size_t)sz : 1);
    if (buf && sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    *len = sz > 0 ? (size_t)sz : 0;
    return buf;
}

static int write_file(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    int ok;

    if (!f) return -1;
    ok = fwrite(buf, 1, len, f) == len;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

int main(int argc, char **argv)
{
    OQS_KEM *kem;
    unsigned char *pk, *sk, *ct, *ss, *in = NULL, *in2 = NULL;
    size_t inl = 0, in2l = 0;
    int rc = 2;

    if (argc < 5) {
        fprintf(stderr, "usage: see source\n");
        return 2;
    }
    OQS_init();
    kem = OQS_KEM_new(argv[2]);
    if (!kem) {
        fprintf(stderr, "liboqs has no %s\n", argv[2]);
        return 2;
    }
    pk = malloc(kem->length_public_key);
    sk = malloc(kem->length_secret_key);
    ct = malloc(kem->length_ciphertext);
    ss = malloc(kem->length_shared_secret);
    if (!pk || !sk || !ct || !ss) goto out;

    if (strcmp(argv[1], "keygen") == 0 && argc == 5) {
        unsigned char seed[64];
        if (kem->length_keypair_seed != sizeof seed) goto out;
        OQS_randombytes(seed, sizeof seed);
        if (OQS_KEM_keypair_derand(kem, pk, sk, seed) != OQS_SUCCESS)
            rc = 1;
        else if (write_file(argv[3], seed, sizeof seed) == 0 &&
                 write_file(argv[4], pk, kem->length_public_key) == 0)
            rc = 0;
    } else if ((strcmp(argv[1], "pk") == 0 && argc == 5) ||
               (strcmp(argv[1], "decaps") == 0 && argc == 6)) {
        in = read_file(argv[3], &inl);
        if (!in) goto out;
        if (inl != kem->length_keypair_seed ||
            OQS_KEM_keypair_derand(kem, pk, sk, in) != OQS_SUCCESS) {
            rc = 1;
        } else if (argv[1][0] == 'p') {
            rc = write_file(argv[4], pk, kem->length_public_key) == 0 ? 0 : 2;
        } else {
            in2 = read_file(argv[4], &in2l);
            if (!in2) goto out;
            if (in2l != kem->length_ciphertext ||
                OQS_KEM_decaps(kem, ss, in2, sk) != OQS_SUCCESS)
                rc = 1;
            else
                rc = write_file(argv[5], ss, kem->length_shared_secret) == 0 ? 0 : 2;
        }
    } else if (strcmp(argv[1], "encaps") == 0 && argc == 6) {
        in = read_file(argv[3], &inl);
        if (!in) goto out;
        if (inl != kem->length_public_key ||
            OQS_KEM_encaps(kem, ct, ss, in) != OQS_SUCCESS)
            rc = 1;
        else if (write_file(argv[4], ct, kem->length_ciphertext) == 0 &&
                 write_file(argv[5], ss, kem->length_shared_secret) == 0)
            rc = 0;
    } else {
        fprintf(stderr, "usage: see source\n");
    }

out:
    if (rc == 1)
        fprintf(stderr, "liboqs rejected the input\n");
    if (sk) OQS_MEM_cleanse(sk, kem->length_secret_key);
    free(pk); free(sk); free(ct); free(ss); free(in); free(in2);
    OQS_KEM_free(kem);
    OQS_destroy();
    return rc;
}
