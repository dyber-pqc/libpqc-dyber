/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * libFuzzer target: the SubjectPublicKeyInfo and PKCS#8 decoders
 * (include/pqc/encoding.h) on untrusted DER.
 *
 * Input layout:  [mode] [der...]
 *   mode bit 0  0: pqc_spki_decode, 1: pqc_pkcs8_decode
 *
 * Besides memory safety, checks that only canonical DER is accepted:
 * whatever decodes must re-encode to exactly the input bytes. A PKCS#8
 * key is re-encoded in the form it was found in, without and with its
 * public key (v1 and v2); a v2 key without the publicKey field, which RFC
 * 5958 allows, must equal the v1 encoding but for the version octet.
 * The input is copied to an exact-size heap buffer so AddressSanitizer
 * sees any read past it. Attributes ([0]) are accepted and not
 * re-encoded, so inputs carrying them are exempt from the comparison.
 */
#include "fuzz_common.h"

#define MAX_DER 16384

/* Offset of the version octet in a OneAsymmetricKey we wrote. */
static size_t version_offset(const uint8_t *d)
{
    size_t hdr = d[1] < 0x80 ? 2 : 2 + (size_t)(d[1] & 0x7F);
    return hdr + 2;   /* 02 01 vv */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t *der, *out, *out2, *seed, *sk, *pk;
    size_t dl, ol, ol2, sl, kl, pl;
    const char *alg = NULL;
    pqc_privkey_format_t fmt = PQC_PRIVKEY_EXPANDED;

    if (size < 1 || size - 1 > MAX_DER)
        return 0;
    dl = size - 1;
    der = fuzz_fill(dl, data + 1, dl);
    out = (uint8_t *)malloc(MAX_DER + 4096);
    out2 = (uint8_t *)malloc(MAX_DER + 4096);
    seed = (uint8_t *)malloc(96);
    sk = (uint8_t *)malloc(MAX_DER);
    pk = (uint8_t *)malloc(MAX_DER);
    if (!out || !out2 || !seed || !sk || !pk) abort();
    sl = 96; kl = MAX_DER; pl = MAX_DER;
    ol = ol2 = MAX_DER + 4096;

    if ((data[0] & 1) == 0) {
        if (pqc_spki_decode(der, dl, &alg, pk, &pl) == PQC_OK) {
            if (pqc_spki_encode(alg, pk, pl, out, &ol) != PQC_OK ||
                ol != dl || memcmp(out, der, dl) != 0)
                abort();
        }
    } else if (pqc_pkcs8_decode(der, dl, &alg, &fmt, seed, &sl, sk, &kl,
                                pk, &pl) == PQC_OK) {
        const uint8_t *s = sl ? seed : NULL;
        int same;
        if (pqc_pkcs8_encode(alg, fmt, s, sl, sk, kl, NULL, 0, out, &ol) != PQC_OK ||
            pqc_pkcs8_encode(alg, fmt, s, sl, sk, kl, pk, pl, out2, &ol2) != PQC_OK)
            abort();
        same = (ol == dl && memcmp(out, der, dl) == 0) ||
               (ol2 == dl && memcmp(out2, der, dl) == 0);
        if (!same && ol == dl) {
            size_t v = version_offset(out);
            same = der[v] == 1 && memcmp(out, der, v) == 0 &&
                   memcmp(out + v + 1, der + v + 1, dl - v - 1) == 0;
        }
        /* Only attributes ([0], right after privateKey) can account for
         * any other difference: the input's contents must be ours (but
         * for the version) followed by an A0 element. */
        if (!same) {
            size_t ho = version_offset(out) - 2, hi = version_offset(der) - 2;
            size_t co = ol - ho;
            if (!(hi < dl && dl - hi > co && der[hi + co] == 0xA0 &&
                  memcmp(out + ho, der + hi, 2) == 0 &&
                  memcmp(out + ho + 3, der + hi + 3, co - 3) == 0))
                abort();
        }
    }

    free(der); free(out); free(out2); free(seed); free(sk); free(pk);
    return 0;
}
