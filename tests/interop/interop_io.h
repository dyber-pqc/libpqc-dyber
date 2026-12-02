/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * File helpers shared by the interop command-line tools. Not installed.
 */

#ifndef PQC_INTEROP_IO_H
#define PQC_INTEROP_IO_H

#include <stddef.h>

#include "pqc/encoding.h"

unsigned char *read_file(const char *path, size_t *len);

int write_file(const char *path, const unsigned char *buf, size_t len);

pqc_privkey_format_t parse_format(const char *s);

const char *format_name(pqc_privkey_format_t f);

int write_der_keys(const char *alg, pqc_privkey_format_t fmt,
                   const unsigned char *seed, size_t seed_len,
                   const unsigned char *pk, size_t pk_len,
                   const unsigned char *sk, size_t sk_len,
                   const char *spki_path, const char *pkcs8_path);

#endif /* PQC_INTEROP_IO_H */
