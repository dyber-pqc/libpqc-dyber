/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ML-KEM (FIPS 203) - Module-Lattice-Based Key-Encapsulation Mechanism.
 *
 * The arithmetic, K-PKE and the Fujisaki-Okamoto transform are
 * mlkem-native v2.1.0 (mlkem-native/, unmodified; see README.md), whose
 * C code is proved memory- and type-safe with CBMC. This file maps the
 * library's interface onto it:
 *
 *   pqc_mlkem_keygen         ML-KEM.KeyGen (Algorithm 19)
 *   pqc_mlkem_keygen_derand  ML-KEM.KeyGen_internal(d, z) (Algorithm 16)
 *   pqc_mlkem_encaps         ML-KEM.Encaps (Algorithm 20), with the
 *                            section 7.2 modulus check on ek
 *   pqc_mlkem_encaps_derand  ML-KEM.Encaps_internal(ek, m) (Algorithm 17),
 *                            with the same check
 *   pqc_mlkem_decaps         ML-KEM.Decaps (Algorithm 21), with the
 *                            section 7.3 hash check on dk
 *
 * Until 0.4.0 this was an adaptation of the pq-crystals Kyber reference
 * code. The outputs are the same: both reproduce the NIST ACVP vectors.
 */

#include <string.h>

#include "core/kem/mlkem/mlkem.h"
#include "core/kem/mlkem/mlkem_native_api.h"
#include "core/common/mem_internal.h"
#include "pqc/common.h"

/* ================================================================= */
/*  Pre-initialised parameter sets                                     */
/* ================================================================= */

const pqc_mlkem_params_t PQC_MLKEM_512 = {
    .name               = "ML-KEM-512",
    .k                  = PQC_MLKEM512_K,
    .eta1               = PQC_MLKEM512_ETA1,
    .eta2               = PQC_MLKEM512_ETA2,
    .du                 = PQC_MLKEM512_DU,
    .dv                 = PQC_MLKEM512_DV,
    .poly_compressed_du = PQC_MLKEM512_POLYCOMPRESSEDBYTES_DU,
    .poly_compressed_dv = PQC_MLKEM512_POLYCOMPRESSEDBYTES_DV,
    .polyvec_bytes      = PQC_MLKEM512_POLYVECBYTES,
    .polyvec_compressed = PQC_MLKEM512_POLYVECCOMPRESSEDBYTES,
    .indcpa_pk_bytes    = PQC_MLKEM512_INDCPA_PUBLICKEYBYTES,
    .indcpa_sk_bytes    = PQC_MLKEM512_INDCPA_SECRETKEYBYTES,
    .indcpa_bytes       = PQC_MLKEM512_INDCPA_BYTES,
    .pk_bytes           = PQC_MLKEM512_PUBLICKEYBYTES,
    .sk_bytes           = PQC_MLKEM512_SECRETKEYBYTES,
    .ct_bytes           = PQC_MLKEM512_CIPHERTEXTBYTES,
    .ss_bytes           = PQC_MLKEM_SSBYTES,
};

const pqc_mlkem_params_t PQC_MLKEM_768 = {
    .name               = "ML-KEM-768",
    .k                  = PQC_MLKEM768_K,
    .eta1               = PQC_MLKEM768_ETA1,
    .eta2               = PQC_MLKEM768_ETA2,
    .du                 = PQC_MLKEM768_DU,
    .dv                 = PQC_MLKEM768_DV,
    .poly_compressed_du = PQC_MLKEM768_POLYCOMPRESSEDBYTES_DU,
    .poly_compressed_dv = PQC_MLKEM768_POLYCOMPRESSEDBYTES_DV,
    .polyvec_bytes      = PQC_MLKEM768_POLYVECBYTES,
    .polyvec_compressed = PQC_MLKEM768_POLYVECCOMPRESSEDBYTES,
    .indcpa_pk_bytes    = PQC_MLKEM768_INDCPA_PUBLICKEYBYTES,
    .indcpa_sk_bytes    = PQC_MLKEM768_INDCPA_SECRETKEYBYTES,
    .indcpa_bytes       = PQC_MLKEM768_INDCPA_BYTES,
    .pk_bytes           = PQC_MLKEM768_PUBLICKEYBYTES,
    .sk_bytes           = PQC_MLKEM768_SECRETKEYBYTES,
    .ct_bytes           = PQC_MLKEM768_CIPHERTEXTBYTES,
    .ss_bytes           = PQC_MLKEM_SSBYTES,
};

const pqc_mlkem_params_t PQC_MLKEM_1024 = {
    .name               = "ML-KEM-1024",
    .k                  = PQC_MLKEM1024_K,
    .eta1               = PQC_MLKEM1024_ETA1,
    .eta2               = PQC_MLKEM1024_ETA2,
    .du                 = PQC_MLKEM1024_DU,
    .dv                 = PQC_MLKEM1024_DV,
    .poly_compressed_du = PQC_MLKEM1024_POLYCOMPRESSEDBYTES_DU,
    .poly_compressed_dv = PQC_MLKEM1024_POLYCOMPRESSEDBYTES_DV,
    .polyvec_bytes      = PQC_MLKEM1024_POLYVECBYTES,
    .polyvec_compressed = PQC_MLKEM1024_POLYVECCOMPRESSEDBYTES,
    .indcpa_pk_bytes    = PQC_MLKEM1024_INDCPA_PUBLICKEYBYTES,
    .indcpa_sk_bytes    = PQC_MLKEM1024_INDCPA_SECRETKEYBYTES,
    .indcpa_bytes       = PQC_MLKEM1024_INDCPA_BYTES,
    .pk_bytes           = PQC_MLKEM1024_PUBLICKEYBYTES,
    .sk_bytes           = PQC_MLKEM1024_SECRETKEYBYTES,
    .ct_bytes           = PQC_MLKEM1024_CIPHERTEXTBYTES,
    .ss_bytes           = PQC_MLKEM_SSBYTES,
};

/* The sizes the library advertises must be the ones mlkem-native uses. */
#if PQC_MLKEM512_PUBLICKEYBYTES != MLKEM512_PUBLICKEYBYTES ||     \
    PQC_MLKEM512_SECRETKEYBYTES != MLKEM512_SECRETKEYBYTES ||     \
    PQC_MLKEM512_CIPHERTEXTBYTES != MLKEM512_CIPHERTEXTBYTES ||   \
    PQC_MLKEM768_PUBLICKEYBYTES != MLKEM768_PUBLICKEYBYTES ||     \
    PQC_MLKEM768_SECRETKEYBYTES != MLKEM768_SECRETKEYBYTES ||     \
    PQC_MLKEM768_CIPHERTEXTBYTES != MLKEM768_CIPHERTEXTBYTES ||   \
    PQC_MLKEM1024_PUBLICKEYBYTES != MLKEM1024_PUBLICKEYBYTES ||   \
    PQC_MLKEM1024_SECRETKEYBYTES != MLKEM1024_SECRETKEYBYTES ||   \
    PQC_MLKEM1024_CIPHERTEXTBYTES != MLKEM1024_CIPHERTEXTBYTES || \
    PQC_MLKEM_SSBYTES != MLKEM_BYTES || PQC_MLKEM_SYMBYTES != MLKEM_SYMBYTES
#error "ML-KEM sizes differ between mlkem_params.h and mlkem-native"
#endif

/* ================================================================= */
/*  Dispatch to the mlkem-native build for the parameter set           */
/* ================================================================= */

/* The parameter set is identified by its module rank k, so a copy of
 * one of the PQC_MLKEM_* structures selects the same code. */
static int mlkem_level(const pqc_mlkem_params_t *params)
{
    switch (params->k) {
    case PQC_MLKEM512_K:  return 512;
    case PQC_MLKEM768_K:  return 768;
    case PQC_MLKEM1024_K: return 1024;
    default:              return 0;
    }
}

static pqc_status_t mlkem_status(int rc)
{
    switch (rc) {
    case 0:                     return PQC_OK;
    case MLK_ERR_RNG_FAIL:      return PQC_ERROR_RNG_FAILED;
    case MLK_ERR_INVALID_PK:    return PQC_ERROR_INVALID_KEY;
    case MLK_ERR_INVALID_SK:    return PQC_ERROR_INVALID_KEY;
    case MLK_ERR_OUT_OF_MEMORY: return PQC_ERROR_ALLOC;
    default:                    return PQC_ERROR_INTERNAL;
    }
}

/* ================================================================= */
/*  Key generation                                                     */
/* ================================================================= */

/*
 * ML-KEM.KeyGen: mlkem-native draws d || z (64 bytes) from the library
 * RNG in one call and runs KeyGen_internal(d, z). The secret key is
 * dk = dk_PKE || ek || H(ek) || z.
 */
pqc_status_t pqc_mlkem_keygen(const pqc_mlkem_params_t *params,
                               uint8_t *pk,
                               uint8_t *sk)
{
    int rc;

    if (!params || !pk || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_keypair(pk, sk);  break;
    case 768:  rc = pqc_mlkem_native768_keypair(pk, sk);  break;
    case 1024: rc = pqc_mlkem_native1024_keypair(pk, sk); break;
    default:   return PQC_ERROR_INVALID_ARGUMENT;
    }
    return mlkem_status(rc);
}

pqc_status_t pqc_mlkem_keygen_derand(const pqc_mlkem_params_t *params,
                                      uint8_t *pk,
                                      uint8_t *sk,
                                      const uint8_t coins[2 * PQC_MLKEM_SYMBYTES])
{
    int rc;

    if (!params || !pk || !sk || !coins)
        return PQC_ERROR_INVALID_ARGUMENT;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_keypair_derand(pk, sk, coins);  break;
    case 768:  rc = pqc_mlkem_native768_keypair_derand(pk, sk, coins);  break;
    case 1024: rc = pqc_mlkem_native1024_keypair_derand(pk, sk, coins); break;
    default:   return PQC_ERROR_INVALID_ARGUMENT;
    }
    return mlkem_status(rc);
}

/*
 * pqc_kem_keygen_from_seed() for ML-KEM (FIPS 203 section 7.1; RFC 9935
 * "seed" private keys): KeyGen_internal(d, z), with the seed copied first
 * so that it may overlap pk or sk.
 */
pqc_status_t pqc_mlkem_keygen_internal(const pqc_mlkem_params_t *params,
                                        uint8_t *pk,
                                        uint8_t *sk,
                                        const uint8_t *seed)
{
    uint8_t dz[PQC_MLKEM_SEEDBYTES];
    pqc_status_t rc;

    if (!params || !pk || !sk || !seed)
        return PQC_ERROR_INVALID_ARGUMENT;

    memcpy(dz, seed, sizeof dz);
    rc = pqc_mlkem_keygen_derand(params, pk, sk, dz);
    pqc_memzero(dz, sizeof dz);
    return rc;
}

/* ================================================================= */
/*  Key checks, for keys read from outside (the PKCS#8 decoder)        */
/* ================================================================= */

/* FIPS 203 section 7.2 modulus check on an encapsulation key: 1 if it
 * passes, 0 if not. */
int pqc_mlkem_check_ek(const pqc_mlkem_params_t *params, const uint8_t *pk)
{
    int rc;

    if (!params || !pk)
        return 0;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_check_pk(pk);  break;
    case 768:  rc = pqc_mlkem_native768_check_pk(pk);  break;
    case 1024: rc = pqc_mlkem_native1024_check_pk(pk); break;
    default:   return 0;
    }
    return rc == 0;
}

/* FIPS 203 section 7.3 hash check on a decapsulation key, plus the
 * modulus check on the ek embedded in it: 1 if both pass, 0 if not. */
int pqc_mlkem_check_dk(const pqc_mlkem_params_t *params, const uint8_t *sk)
{
    int rc;

    if (!params || !sk)
        return 0;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_check_sk(sk);  break;
    case 768:  rc = pqc_mlkem_native768_check_sk(sk);  break;
    case 1024: rc = pqc_mlkem_native1024_check_sk(sk); break;
    default:   return 0;
    }
    if (rc != 0)
        return 0;
    return pqc_mlkem_check_ek(params, sk + params->indcpa_sk_bytes);
}

/*
 * Pairwise consistency test on a decapsulation key: encapsulate to the ek
 * embedded in it and decapsulate. A dk_PKE that does not belong to that ek
 * fails to decrypt, and implicit rejection then returns a different secret.
 * Returns 1 if the secrets agree. (RFC 9935 needs this to reject keys
 * whose parts pass the hash check but do not belong together.)
 */
int pqc_mlkem_pct(const pqc_mlkem_params_t *params, const uint8_t *sk)
{
    static const uint8_t m[PQC_MLKEM_SYMBYTES] = {
        0x50, 0x51, 0x43, 0x2d, 0x44, 0x59, 0x42, 0x45,  /* "PQC-DYBER PCT" */
        0x52, 0x20, 0x50, 0x43, 0x54, 0x00, 0x00, 0x00,
    };
    uint8_t ct[PQC_MLKEM1024_CIPHERTEXTBYTES];
    uint8_t ss1[PQC_MLKEM_SSBYTES], ss2[PQC_MLKEM_SSBYTES];
    int ok = 0;

    if (!params || !sk || mlkem_level(params) == 0)
        return 0;

    if (pqc_mlkem_encaps_derand(params, ct, ss1, sk + params->indcpa_sk_bytes,
                                m) == PQC_OK &&
        pqc_mlkem_decaps(params, ss2, ct, sk) == PQC_OK)
        ok = memcmp(ss1, ss2, sizeof ss1) == 0;  /* the outcome is public */

    pqc_memzero(ss1, sizeof ss1);
    pqc_memzero(ss2, sizeof ss2);
    return ok;
}

/* ================================================================= */
/*  Encapsulation                                                      */
/* ================================================================= */

/*
 * ML-KEM.Encaps: mlkem-native draws m (32 bytes) from the library RNG and
 * runs Encaps_internal(ek, m). That begins with the FIPS 203 section 7.2
 * modulus check -- ek must equal ByteEncode12(ByteDecode12(ek)) -- and
 * returns PQC_ERROR_INVALID_KEY if it fails. (Until 0.3.0 this library
 * did not check, so an ek with a coefficient >= q was used as if
 * reduced.)
 */
pqc_status_t pqc_mlkem_encaps(const pqc_mlkem_params_t *params,
                               uint8_t *ct,
                               uint8_t *ss,
                               const uint8_t *pk)
{
    int rc;

    if (!params || !ct || !ss || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_enc(ct, ss, pk);  break;
    case 768:  rc = pqc_mlkem_native768_enc(ct, ss, pk);  break;
    case 1024: rc = pqc_mlkem_native1024_enc(ct, ss, pk); break;
    default:   return PQC_ERROR_INVALID_ARGUMENT;
    }
    return mlkem_status(rc);
}

pqc_status_t pqc_mlkem_encaps_derand(const pqc_mlkem_params_t *params,
                                      uint8_t *ct,
                                      uint8_t *ss,
                                      const uint8_t *pk,
                                      const uint8_t coins[PQC_MLKEM_SYMBYTES])
{
    int rc;

    if (!params || !ct || !ss || !pk || !coins)
        return PQC_ERROR_INVALID_ARGUMENT;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_enc_derand(ct, ss, pk, coins);  break;
    case 768:  rc = pqc_mlkem_native768_enc_derand(ct, ss, pk, coins);  break;
    case 1024: rc = pqc_mlkem_native1024_enc_derand(ct, ss, pk, coins); break;
    default:   return PQC_ERROR_INVALID_ARGUMENT;
    }
    return mlkem_status(rc);
}

/* ================================================================= */
/*  Decapsulation                                                      */
/* ================================================================= */

/*
 * ML-KEM.Decaps. mlkem-native begins with the FIPS 203 section 7.3 hash
 * check -- the H(ek) stored in dk must be the hash of the ek stored in
 * dk -- and returns PQC_ERROR_INVALID_KEY if it fails. That is a property
 * of the key alone, independent of any ciphertext, and a key from this
 * library's key generation always passes. (Until 0.3.0 it was not
 * checked.) Otherwise the result is always PQC_OK: a ciphertext that
 * does not re-encrypt to itself yields the implicit-rejection key
 * J(z || c), selected in constant time, so that the caller cannot tell
 * rejection from success.
 */
pqc_status_t pqc_mlkem_decaps(const pqc_mlkem_params_t *params,
                               uint8_t *ss,
                               const uint8_t *ct,
                               const uint8_t *sk)
{
    int rc;

    if (!params || !ss || !ct || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    switch (mlkem_level(params)) {
    case 512:  rc = pqc_mlkem_native512_dec(ss, ct, sk);  break;
    case 768:  rc = pqc_mlkem_native768_dec(ss, ct, sk);  break;
    case 1024: rc = pqc_mlkem_native1024_dec(ss, ct, sk); break;
    default:   return PQC_ERROR_INVALID_ARGUMENT;
    }
    return mlkem_status(rc);
}

/* ================================================================= */
/*  Vtable registration for the unified KEM API                        */
/* ================================================================= */

#include "pqc/algorithms.h"
#include "core/kem/kem_internal.h"

#define DEFINE_MLKEM_OPS(SUFFIX, PARAMS, LEVEL)                                \
    static pqc_status_t mlkem_##SUFFIX##_keygen(uint8_t *pk, uint8_t *sk) {    \
        return pqc_mlkem_keygen(&PARAMS, pk, sk);                              \
    }                                                                          \
    static pqc_status_t mlkem_##SUFFIX##_encaps(uint8_t *ct, uint8_t *ss,      \
                                                 const uint8_t *pk) {          \
        return pqc_mlkem_encaps(&PARAMS, ct, ss, pk);                          \
    }                                                                          \
    static pqc_status_t mlkem_##SUFFIX##_decaps(uint8_t *ss,                   \
                                                 const uint8_t *ct,            \
                                                 const uint8_t *sk) {          \
        return pqc_mlkem_decaps(&PARAMS, ss, ct, sk);                          \
    }                                                                          \
    static pqc_status_t mlkem_##SUFFIX##_keygen_seed(uint8_t *pk, uint8_t *sk, \
                                                     const uint8_t *seed) {    \
        return pqc_mlkem_keygen_internal(&PARAMS, pk, sk, seed);               \
    }                                                                          \
    static const pqc_kem_vtable_t mlkem_##SUFFIX##_vtable = {                  \
        .algorithm_name    = PQC_KEM_ML_KEM_##SUFFIX,                          \
        .security_level    = PQC_SECURITY_LEVEL_##LEVEL,                       \
        .nist_standard     = "FIPS 203",                                       \
        .public_key_size   = PQC_MLKEM##SUFFIX##_PUBLICKEYBYTES,               \
        .secret_key_size   = PQC_MLKEM##SUFFIX##_SECRETKEYBYTES,               \
        .ciphertext_size   = PQC_MLKEM##SUFFIX##_CIPHERTEXTBYTES,              \
        .shared_secret_size = PQC_MLKEM_SSBYTES,                               \
        .keygen = mlkem_##SUFFIX##_keygen,                                     \
        .encaps = mlkem_##SUFFIX##_encaps,                                     \
        .decaps = mlkem_##SUFFIX##_decaps,                                     \
        .seed_size = PQC_MLKEM_SEEDBYTES,                                      \
        .keygen_from_seed = mlkem_##SUFFIX##_keygen_seed,                      \
    };

DEFINE_MLKEM_OPS(512,  PQC_MLKEM_512,  1)
DEFINE_MLKEM_OPS(768,  PQC_MLKEM_768,  3)
DEFINE_MLKEM_OPS(1024, PQC_MLKEM_1024, 5)

int pqc_kem_mlkem_register(void) {
    int rc = 0;
    rc |= pqc_kem_add_vtable(&mlkem_512_vtable);
    rc |= pqc_kem_add_vtable(&mlkem_768_vtable);
    rc |= pqc_kem_add_vtable(&mlkem_1024_vtable);
    return rc;
}
