/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One Streamlined NTRU Prime parameter set: the vendored reference
 * implementation (ref/, NIST round-3 package ntruprime-20201007) compiled
 * as a single translation unit, with every external symbol prefixed by
 * parameter set (ref/namespace.h) so all five link into one library. The
 * including file defines SNTRUP_P (761, 857, 953, 1013 or 1277),
 * SNTRUP_VTABLE_NAME, the algorithm name it registers, and
 * SNTRUP_SECURITY_LEVEL.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/kem/kem_internal.h"
#include "core/common/hash/sha2.h"

#include "ref/namespace.h"
#include "ref/randombytes.h"
#include "ref/crypto_hash_sha512.h"
#include "ref/api.h"

/* Before kem.c: params.h defines p, q and w as macros. */
#include "ref/uint32.c"
#include "ref/int32.c"
#include "ref/crypto_sort_uint32.c"
#include "ref/Encode.c"
#include "ref/Decode.c"
#include "ref/kem.c"

/* The reference's sizes agree with the official api.h. */
typedef char sntrup_check_pk[PublicKeys_bytes == CRYPTO_PUBLICKEYBYTES ? 1 : -1];
typedef char sntrup_check_ct[Ciphertexts_bytes + Confirm_bytes == CRYPTO_CIPHERTEXTBYTES ? 1 : -1];
typedef char sntrup_check_sk[SecretKeys_bytes + PublicKeys_bytes + Inputs_bytes + Hash_bytes
                             == CRYPTO_SECRETKEYBYTES ? 1 : -1];
typedef char sntrup_check_p[p == SNTRUP_P ? 1 : -1];

#undef p
#undef q
#undef w

static pqc_status_t sntrup_level_keygen(uint8_t *pk, uint8_t *sk)
{
    sntrup_rng_failed = 0;
    (void)crypto_kem_keypair(pk, sk);
    if (sntrup_rng_failed) {
        sntrup_rng_failed = 0;
        pqc_memzero(pk, CRYPTO_PUBLICKEYBYTES);
        pqc_memzero(sk, CRYPTO_SECRETKEYBYTES);
        return PQC_ERROR_RNG_FAILED;
    }
    return PQC_OK;
}

static pqc_status_t sntrup_level_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    sntrup_rng_failed = 0;
    (void)crypto_kem_enc(ct, ss, pk);
    if (sntrup_rng_failed) {
        sntrup_rng_failed = 0;
        pqc_memzero(ct, CRYPTO_CIPHERTEXTBYTES);
        pqc_memzero(ss, CRYPTO_BYTES);
        return PQC_ERROR_RNG_FAILED;
    }
    return PQC_OK;
}

static pqc_status_t sntrup_level_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    /*
     * Always PQC_OK: an invalid ciphertext yields the implicit-rejection
     * secret, and reporting which case occurred would hand an attacker a
     * plaintext-checking oracle.
     */
    (void)crypto_kem_dec(ss, ct, sk);
    return PQC_OK;
}

const pqc_kem_vtable_t CRYPTO_NAMESPACE(vtable) = {
    .algorithm_name     = SNTRUP_VTABLE_NAME,
    .security_level     = SNTRUP_SECURITY_LEVEL,
    .nist_standard      = "Streamlined NTRU Prime (NIST round 3)",
    .public_key_size    = CRYPTO_PUBLICKEYBYTES,
    .secret_key_size    = CRYPTO_SECRETKEYBYTES,
    .ciphertext_size    = CRYPTO_CIPHERTEXTBYTES,
    .shared_secret_size = CRYPTO_BYTES,
    .keygen             = sntrup_level_keygen,
    .encaps             = sntrup_level_encaps,
    .decaps             = sntrup_level_decaps,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(SNTRUP_STACK_KIB),
};
