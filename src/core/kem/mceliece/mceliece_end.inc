/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * End of one Classic McEliece parameter set (see mceliece_begin.inc):
 * the library vtable over the reference's crypto_kem_* functions.
 */

#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic pop
#endif

/* controlbits.c leaves these defined. */
#undef A
#undef B
#undef q

/*
 * The vendored code returns 0 on success, -2 if the RNG failed and -3 if
 * key generation could not allocate its working memory (see README.md).
 */
static pqc_status_t mceliece_level_keygen(uint8_t *pk, uint8_t *sk)
{
    switch (crypto_kem_keypair(pk, sk)) {
    case 0:
        return PQC_OK;
    case -3:
        return PQC_ERROR_ALLOC;
    default:
        return PQC_ERROR_RNG_FAILED;
    }
}

static pqc_status_t mceliece_level_encaps(uint8_t *ct, uint8_t *ss,
                                          const uint8_t *pk)
{
    switch (crypto_kem_enc(ct, ss, pk)) {
    case 0:
        return PQC_OK;
    case -2:
        return PQC_ERROR_RNG_FAILED;
    default:
        /*
         * mceliece6960119 only: the public key's padding bits (its rows
         * are not a whole number of bytes) are not all zero.
         */
        return PQC_ERROR_INVALID_KEY;
    }
}

static pqc_status_t mceliece_level_decaps(uint8_t *ss, const uint8_t *ct,
                                          const uint8_t *sk)
{
    /*
     * A ciphertext that does not decode gives the implicit-rejection
     * secret, derived from the secret string s, and is not reported:
     * that would be a plaintext-checking oracle. The one failure returned
     * is mceliece6960119's check that the ciphertext's padding bits are
     * zero, which depends only on the (public) ciphertext.
     */
    return crypto_kem_dec(ss, ct, sk) == 0 ? PQC_OK
                                           : PQC_ERROR_DECAPSULATION_FAILED;
}

const pqc_kem_vtable_t CRYPTO_NAMESPACE(vtable) = {
    .algorithm_name     = MCELIECE_VTABLE_NAME,
    .security_level     = MCELIECE_SECURITY_LEVEL,
    .nist_standard      = "Classic McEliece (NIST round 4)",
    .public_key_size    = CRYPTO_PUBLICKEYBYTES,
    .secret_key_size    = CRYPTO_SECRETKEYBYTES,
    .ciphertext_size    = CRYPTO_CIPHERTEXTBYTES,
    .shared_secret_size = CRYPTO_BYTES,
    .keygen             = mceliece_level_keygen,
    .encaps             = mceliece_level_encaps,
    .decaps             = mceliece_level_decaps,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(MCELIECE_STACK_KIB),
};
