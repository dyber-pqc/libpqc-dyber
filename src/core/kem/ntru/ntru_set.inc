/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One NTRU parameter set: the vendored round 3 reference implementation
 * (ref/, see README.md) compiled as a single translation unit, with every
 * external symbol prefixed by the set's name (ref/namespace.h) so all
 * four sets link into one library. The including file defines NTRU_SET
 * (e.g. ntruhps2048509), NTRU_SET_ID (1 to 4, which selects ref/<set>/),
 * NTRU_VTABLE_NAME (the algorithm name it registers) and
 * NTRU_SECURITY_LEVEL.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "core/kem/kem_internal.h"

#include "ref/namespace.h"
#include "ref/params.h"

/*
 * Several reference files define file-local helpers with the same name
 * (mod3 three times, both_negative_mask twice); give each a distinct
 * name so the files can share this translation unit.
 */
#include "ref/cmov.c"
#ifdef NTRU_HPS
#include "ref/crypto_sort_int32.c"
#endif
#include "ref/pack3.c"
#include "ref/packq.c"
#include "ref/poly.c"
#include "ref/poly_lift.c"
#define mod3 ntru_poly_mod_mod3
#include "ref/poly_mod.c"
#undef mod3
#define both_negative_mask ntru_r2_both_negative_mask
#include "ref/poly_r2_inv.c"
#undef both_negative_mask
#include "ref/poly_rq_mul.c"
#define mod3 ntru_s3_inv_mod3
#define both_negative_mask ntru_s3_both_negative_mask
#include "ref/poly_s3_inv.c"
#undef mod3
#undef both_negative_mask
#include "ref/sample.c"
#define mod3 ntru_sample_iid_mod3
#include "ref/sample_iid.c"
#undef mod3
#include "ref/owcpa.c"
#include "ref/kem.c"

/* api.h states the sizes; params.h derives them. They must agree. */
typedef char NTRU_NS2_(NTRU_SET, pk_size_check)
    [CRYPTO_PUBLICKEYBYTES == NTRU_PUBLICKEYBYTES ? 1 : -1];
typedef char NTRU_NS2_(NTRU_SET, sk_size_check)
    [CRYPTO_SECRETKEYBYTES == NTRU_SECRETKEYBYTES ? 1 : -1];
typedef char NTRU_NS2_(NTRU_SET, ct_size_check)
    [CRYPTO_CIPHERTEXTBYTES == NTRU_CIPHERTEXTBYTES ? 1 : -1];
typedef char NTRU_NS2_(NTRU_SET, ss_size_check)
    [CRYPTO_BYTES == NTRU_SHAREDKEYBYTES ? 1 : -1];

static pqc_status_t ntru_set_keygen(uint8_t *pk, uint8_t *sk)
{
    return crypto_kem_keypair(pk, sk) == 0 ? PQC_OK : PQC_ERROR_RNG_FAILED;
}

static pqc_status_t ntru_set_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    return crypto_kem_enc(ct, ss, pk) == 0 ? PQC_OK : PQC_ERROR_RNG_FAILED;
}

static pqc_status_t ntru_set_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    /*
     * Always PQC_OK: an invalid ciphertext yields the implicit-rejection
     * secret SHA3-256(s || c), and reporting which case occurred would
     * hand an attacker a plaintext-checking oracle.
     */
    (void)crypto_kem_dec(ss, ct, sk);
    return PQC_OK;
}

const pqc_kem_vtable_t CRYPTO_NAMESPACE(vtable) = {
    .algorithm_name     = NTRU_VTABLE_NAME,
    .security_level     = NTRU_SECURITY_LEVEL,
    .nist_standard      = "NTRU (NIST round 3 finalist, not selected)",
    .public_key_size    = CRYPTO_PUBLICKEYBYTES,
    .secret_key_size    = CRYPTO_SECRETKEYBYTES,
    .ciphertext_size    = CRYPTO_CIPHERTEXTBYTES,
    .shared_secret_size = CRYPTO_BYTES,
    .keygen             = ntru_set_keygen,
    .encaps             = ntru_set_encaps,
    .decaps             = ntru_set_decaps,
};
