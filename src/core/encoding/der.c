/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Minimal, strict DER reader and writer; see der.h.
 */

#include "core/encoding/der.h"

void pqc_der_reader_init(pqc_der_reader *r, const uint8_t *der, size_t len)
{
    r->p = der;
    r->left = der ? len : 0;
}

int pqc_der_at_end(const pqc_der_reader *r)
{
    return r->left == 0;
}

int pqc_der_peek_tag(const pqc_der_reader *r)
{
    return r->left ? r->p[0] : -1;
}

/*
 * Parse the identifier and length octets at r. On success sets *hdr_len
 * and *content_len, having checked that the contents fit in r->left.
 */
static int der_header(const pqc_der_reader *r, uint8_t tag,
                      size_t *hdr_len, size_t *content_len)
{
    size_t len, n, i;

    if (r->left < 2 || r->p[0] != tag)
        return -1;
    /* Tag number 31 means a multi-octet tag; none of ours is one. */
    if ((tag & 0x1F) == 0x1F)
        return -1;

    if (r->p[1] < 0x80) {
        len = r->p[1];
        n = 0;
    } else {
        n = r->p[1] & 0x7F;
        /* 0x80 is the indefinite form (BER only); 0xFF is reserved. */
        if (n == 0 || n > 4 || r->left - 2 < n)
            return -1;
        /* No leading zero octet: the length must need all n octets. */
        if (r->p[2] == 0)
            return -1;
        len = 0;
        for (i = 0; i < n; i++)
            len = (len << 8) | r->p[2 + i];
        /* The long form is only for lengths of 128 and up. */
        if (len < 0x80)
            return -1;
    }
    if (len > r->left - 2 - n)
        return -1;
    *hdr_len = 2 + n;
    *content_len = len;
    return 0;
}

int pqc_der_read(pqc_der_reader *r, uint8_t tag,
                 const uint8_t **content, size_t *content_len)
{
    size_t hdr, len;

    if (der_header(r, tag, &hdr, &len) != 0)
        return -1;
    *content = r->p + hdr;
    *content_len = len;
    r->p += hdr + len;
    r->left -= hdr + len;
    return 0;
}

int pqc_der_enter(pqc_der_reader *r, uint8_t tag, pqc_der_reader *inner)
{
    const uint8_t *c;
    size_t len;

    if (pqc_der_read(r, tag, &c, &len) != 0)
        return -1;
    inner->p = c;
    inner->left = len;
    return 0;
}

int pqc_der_read_uint(pqc_der_reader *r, unsigned int *value)
{
    pqc_der_reader save = *r;
    const uint8_t *c;
    size_t len, i;
    unsigned int v = 0;

    if (pqc_der_read(r, PQC_DER_INTEGER, &c, &len) != 0)
        goto fail;
    /* Non-empty; non-negative; no redundant leading 0x00. */
    if (len == 0 || (c[0] & 0x80))
        goto fail;
    if (len > 1 && c[0] == 0 && !(c[1] & 0x80))
        goto fail;
    if (len > sizeof v + 1 || (len == sizeof v + 1 && c[0] != 0))
        goto fail;
    for (i = 0; i < len; i++)
        v = (v << 8) | c[i];
    *value = v;
    return 0;

fail:
    *r = save;
    return -1;
}

size_t pqc_der_size(size_t content_len)
{
    size_t n = 0, l = content_len;

    if (content_len < 0x80)
        return 2 + content_len;
    while (l) {
        n++;
        l >>= 8;
    }
    return 2 + n + content_len;
}

size_t pqc_der_put_header(uint8_t *out, uint8_t tag, size_t content_len)
{
    size_t n = 0, l = content_len, i;

    out[0] = tag;
    if (content_len < 0x80) {
        out[1] = (uint8_t)content_len;
        return 2;
    }
    while (l) {
        n++;
        l >>= 8;
    }
    out[1] = (uint8_t)(0x80 | n);
    for (i = 0; i < n; i++)
        out[2 + i] = (uint8_t)(content_len >> (8 * (n - 1 - i)));
    return 2 + n;
}
