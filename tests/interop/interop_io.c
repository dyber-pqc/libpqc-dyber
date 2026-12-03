/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * File helpers shared by the interop command-line tools. Not installed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "interop_io.h"

unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long sz;

    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (unsigned char *)malloc(sz > 0 ? (size_t)sz : 1);
    if (buf && sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    *len = sz > 0 ? (size_t)sz : 0;
    return buf;
}

int write_file(const char *path, const unsigned char *buf, size_t len)
{
    FILE *f = fopen(path, "wb");
    int ok;

    if (!f) return -1;
    ok = fwrite(buf, 1, len, f) == len;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

/* "seed", "expanded" or "both"; 0 if none of them. */
pqc_privkey_format_t parse_format(const char *s)
{
    if (strcmp(s, "seed") == 0) return PQC_PRIVKEY_SEED;
    if (strcmp(s, "expanded") == 0) return PQC_PRIVKEY_EXPANDED;
    if (strcmp(s, "both") == 0) return PQC_PRIVKEY_BOTH;
    return (pqc_privkey_format_t)0;
}

const char *format_name(pqc_privkey_format_t f)
{
    return f == PQC_PRIVKEY_SEED ? "seed" :
           f == PQC_PRIVKEY_EXPANDED ? "expanded" :
           f == PQC_PRIVKEY_BOTH ? "both" : "?";
}

/* Encode an SPKI and a PKCS#8 file. seed may be NULL (no seed form). */
int write_der_keys(const char *alg, pqc_privkey_format_t fmt,
                   const unsigned char *seed, size_t seed_len,
                   const unsigned char *pk, size_t pk_len,
                   const unsigned char *sk, size_t sk_len,
                   const char *spki_path, const char *pkcs8_path)
{
    unsigned char *der;
    size_t len = 0;
    int rc = -1;

    if (pqc_spki_encode(alg, pk, pk_len, NULL, &len) != PQC_OK) return -1;
    der = (unsigned char *)malloc(len);
    if (!der || pqc_spki_encode(alg, pk, pk_len, der, &len) != PQC_OK ||
        write_file(spki_path, der, len) != 0)
        goto out;
    free(der);
    der = NULL;
    len = 0;
    if (pqc_pkcs8_encode(alg, fmt, seed, seed_len, sk, sk_len, NULL, 0,
                         NULL, &len) != PQC_OK)
        goto out;
    der = (unsigned char *)malloc(len);
    if (der && pqc_pkcs8_encode(alg, fmt, seed, seed_len, sk, sk_len, NULL, 0,
                                der, &len) == PQC_OK &&
        write_file(pkcs8_path, der, len) == 0)
        rc = 0;
out:
    free(der);
    return rc;
}
