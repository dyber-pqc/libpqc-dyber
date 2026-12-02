/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Minimal, strict DER (ITU-T X.690) reader and writer: just enough for
 * SubjectPublicKeyInfo and OneAsymmetricKey. Internal; not installed.
 *
 * The reader accepts only distinguished encodings of what it is asked
 * for: one-byte tags, definite lengths in the shortest form (long form
 * only from 128 up, no leading zero octets, at most four length octets),
 * and no content running past its enclosing element. It never allocates
 * and returns pointers into the input.
 */

#ifndef PQC_DER_H
#define PQC_DER_H

#include <stddef.h>
#include <stdint.h>

/* Tags (one octet: class, constructed bit, number < 31) */
#define PQC_DER_INTEGER       0x02
#define PQC_DER_BIT_STRING    0x03
#define PQC_DER_OCTET_STRING  0x04
#define PQC_DER_NULL          0x05
#define PQC_DER_OID           0x06
#define PQC_DER_SEQUENCE      0x30
#define PQC_DER_CTX_0         0x80  /* [0] IMPLICIT, primitive   */
#define PQC_DER_CTX_1         0x81  /* [1] IMPLICIT, primitive   */
#define PQC_DER_CTX_0_CONS    0xA0  /* [0] IMPLICIT, constructed */

/* Largest content length the reader and writer handle (4 length octets). */
#define PQC_DER_MAX_LEN       0xFFFFFFFFu

typedef struct {
    const uint8_t *p;   /* next unread octet */
    size_t left;        /* octets left in the enclosing element */
} pqc_der_reader;

void pqc_der_reader_init(pqc_der_reader *r, const uint8_t *der, size_t len);

/* 1 if every octet has been consumed. */
int pqc_der_at_end(const pqc_der_reader *r);

/* The tag of the next element, or -1 at the end. */
int pqc_der_peek_tag(const pqc_der_reader *r);

/*
 * Read one element whose tag must be `tag`. On success *content and
 * *content_len give its contents and the reader moves past it; returns 0.
 * Returns -1, and leaves the reader unchanged, on a different tag, a
 * malformed or non-minimal length, or contents running past the end.
 */
int pqc_der_read(pqc_der_reader *r, uint8_t tag,
                 const uint8_t **content, size_t *content_len);

/* pqc_der_read() into a sub-reader over the contents (for SEQUENCE). */
int pqc_der_enter(pqc_der_reader *r, uint8_t tag, pqc_der_reader *inner);

/*
 * Read a non-negative INTEGER that fits in an unsigned int, insisting on
 * the minimal two's-complement encoding. Returns 0 or -1.
 */
int pqc_der_read_uint(pqc_der_reader *r, unsigned int *value);

/* Encoded size of an element with content_len octets of contents. */
size_t pqc_der_size(size_t content_len);

/*
 * Write the tag and length of an element; returns the octets written.
 * The caller has sized the buffer with pqc_der_size().
 */
size_t pqc_der_put_header(uint8_t *out, uint8_t tag, size_t content_len);

#endif /* PQC_DER_H */
