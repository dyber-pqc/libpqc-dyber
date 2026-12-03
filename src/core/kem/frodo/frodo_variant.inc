/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One FrodoKEM parameter set: the vendored reference implementation
 * (ref/, FrodoKEM v1.0 eFrodoKEM, which is the NIST round 3 FrodoKEM)
 * compiled as a single translation unit, with every external symbol
 * prefixed by parameter set (ref/namespace.h) so all six link into one
 * library. The including file defines:
 *
 *   FRODO_VARIANT        symbol prefix, e.g. frodo640aes
 *   FRODO_LEVEL_FILE     "ref/efrodo640.c", "ref/efrodo976.c" or
 *                        "ref/efrodo1344.c"
 *   USE_AES128_FOR_A or USE_SHAKE128_FOR_A
 *   FRODO_VTABLE_NAME    the algorithm name it registers
 *   FRODO_SECURITY_LEVEL
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "core/kem/kem_internal.h"

#include "ref/namespace.h"

#include FRODO_LEVEL_FILE
#include "ref/util.c"
#if defined(USE_AES128_FOR_A)
#include "ref/aes_c.c"
#endif

static pqc_status_t frodo_variant_keygen(uint8_t *pk, uint8_t *sk)
{
    return kem_keypair(pk, sk) == 0 ? PQC_OK : PQC_ERROR_RNG_FAILED;
}

static pqc_status_t frodo_variant_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    return kem_enc(ct, ss, pk) == 0 ? PQC_OK : PQC_ERROR_RNG_FAILED;
}

static pqc_status_t frodo_variant_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    /*
     * Always PQC_OK: an invalid ciphertext yields the implicit-rejection
     * secret, and reporting which case occurred would hand an attacker a
     * plaintext-checking oracle.
     */
    (void)crypto_kem_dec(ss, ct, sk);
    return PQC_OK;
}

#include "core/common/mem_internal.h"

const pqc_kem_vtable_t FRODO_NS(vtable) = {
    .algorithm_name     = FRODO_VTABLE_NAME,
    .security_level     = FRODO_SECURITY_LEVEL,
    .nist_standard      = "FrodoKEM (NIST round 3; eFrodoKEM in the ISO proposal)",
    .public_key_size    = CRYPTO_PUBLICKEYBYTES,
    .secret_key_size    = CRYPTO_SECRETKEYBYTES,
    .ciphertext_size    = CRYPTO_CIPHERTEXTBYTES,
    .shared_secret_size = CRYPTO_BYTES,
    .keygen             = frodo_variant_keygen,
    .encaps             = frodo_variant_encaps,
    .decaps             = frodo_variant_decaps,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(FRODO_STACK_KIB),
};
