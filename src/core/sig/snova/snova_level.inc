/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * One SNOVA parameter set: the vendored SNOVA Round 2 reference
 * implementation (ref/, see README.md) compiled as a single translation
 * unit, with every external symbol prefixed by (v, o, l) (ref/namespace.h)
 * so the parameter sets link into one library.
 *
 * The including file defines v_SNOVA, o_SNOVA and l_SNOVA, and
 * SNOVA_VTABLE_NAME, SNOVA_SECURITY_LEVEL and SNOVA_STANDARD for the
 * vtable it exports.
 *
 * The reference is built as its NIST round 2 package builds the
 * SNOVA_<v>_<o>_16_<l>_SSK instances: sk_is_seed=1 (the secret key is the
 * 48-byte seed pair), PK_EXPAND_SHAKE=0 (the public-key seed is expanded
 * with AES-128-CTR), OPTIMISATION=0 (reference code) and FIXED_ABQ=2
 * (fixed A, B, Q matrices when l < 4).
 *
 * keygen, sign and verify below do what the reference's sign.c
 * (crypto_sign_keypair, crypto_sign, crypto_sign_open) and snova.c
 * (generate_keys_ssk, sign_digest_ssk, verify_signture) do, with three
 * differences: the large key and expanded-public-key structures are on the
 * heap rather than the stack, the signature is detached (the reference
 * returns sig || msg), and verify rejects a signature of the wrong length
 * or, when n*l*l is odd, one whose unused top nibble is not zero.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/sig/sig_internal.h"
#include "core/common/mem_internal.h"
#include "core/common/hash/sha3.h"

#define sk_is_seed      1
#define PK_EXPAND_SHAKE 0
#define OPTIMISATION    0
#define FIXED_ABQ       2

#include "ref/namespace.h"

#include "ref/ct_functions.c"
#include "ref/snova.c"

/* The sizes of the reference's api.h for an SSK build. */
#define SNOVA_PUBLICKEYBYTES bytes_pk
#define SNOVA_SECRETKEYBYTES seed_length
#define SNOVA_SIGBYTES       (bytes_signature + bytes_salt)

/* The message digest the reference signs: SHAKE256(msg), 64 bytes. */
#define SNOVA_DIGESTBYTES 64

static pqc_status_t snova_level_keygen(uint8_t *pk, uint8_t *sk)
{
    uint8_t seed_pair[seed_length];
    snova_key_elems *key_elems;

    /* crypto_sign_keypair(): one 48-byte draw, public seed first. */
    if (pqc_randombytes(seed_pair, sizeof seed_pair) != PQC_OK) {
        /* The RNG may have written part of the seeds before failing. */
        pqc_memzero(seed_pair, sizeof seed_pair);
        return PQC_ERROR_RNG_FAILED;
    }

    key_elems = (snova_key_elems *)pqc_malloc(sizeof *key_elems);
    if (key_elems == NULL) {
        pqc_memzero(seed_pair, sizeof seed_pair);
        return PQC_ERROR_ALLOC;
    }

    /* generate_keys_ssk() */
    snova_init();
    generate_keys_core(key_elems, seed_pair, seed_pair + seed_length_public);
    pk_pack(pk, key_elems);
    memcpy(sk, seed_pair, seed_length);

    pqc_free(key_elems, sizeof *key_elems);
    pqc_memzero(seed_pair, sizeof seed_pair);
    return PQC_OK;
}

static pqc_status_t snova_level_sign(uint8_t *sig, size_t *siglen,
                                     const uint8_t *msg, size_t msglen,
                                     const uint8_t *sk)
{
    uint8_t digest[SNOVA_DIGESTBYTES];
    uint8_t salt[bytes_salt];
    const uint8_t *pk_seed = sk;
    const uint8_t *sk_seed = sk + seed_length_public;
    snova_key_elems *key_elems;

    /* crypto_sign(): hash the message, then draw the salt. */
    pqc_shake256(digest, sizeof digest, msg, msglen);
    if (pqc_randombytes(salt, sizeof salt) != PQC_OK)
        return PQC_ERROR_RNG_FAILED;

    key_elems = (snova_key_elems *)pqc_malloc(sizeof *key_elems);
    if (key_elems == NULL)
        return PQC_ERROR_ALLOC;

    /* sign_digest_ssk() */
    snova_init();
    gen_seeds_and_T12(key_elems->T12, sk_seed);
    gen_A_B_Q_P(&key_elems->map1, pk_seed);
    gen_F(&key_elems->map2, &key_elems->map1, key_elems->T12);
    sign_digest_core(sig, digest, sizeof digest, salt,
                     key_elems->map1.Aalpha, key_elems->map1.Balpha,
                     key_elems->map1.Qalpha1, key_elems->map1.Qalpha2,
                     key_elems->T12, key_elems->map2.F11,
                     key_elems->map2.F12, key_elems->map2.F21,
                     pk_seed, sk_seed);

    pqc_free(key_elems, sizeof *key_elems);
    *siglen = SNOVA_SIGBYTES;
    return PQC_OK;
}

static pqc_status_t snova_level_verify(const uint8_t *msg, size_t msglen,
                                       const uint8_t *sig, size_t siglen,
                                       const uint8_t *pk)
{
    uint8_t digest[SNOVA_DIGESTBYTES];
    public_key_expand *pkx;
    int r;

    if (siglen != SNOVA_SIGBYTES)
        return PQC_ERROR_VERIFICATION_FAILED;
#if GF16s_signature & 1
    /*
     * The signature packs n*l*l nibbles; when that is odd the top nibble
     * of its last byte is padding, which the signer leaves zero and the
     * reference's verify ignores. Rejecting a nonzero one keeps the
     * encoding unique.
     */
    if (sig[bytes_signature - 1] & 0xF0)
        return PQC_ERROR_VERIFICATION_FAILED;
#endif

    /* crypto_sign_open() */
    pqc_shake256(digest, sizeof digest, msg, msglen);

    pkx = (public_key_expand *)pqc_malloc(sizeof *pkx);
    if (pkx == NULL)
        return PQC_ERROR_ALLOC;

    /* verify_signture() -> verify_signture_ref() */
    snova_init();
    expand_public_core(pkx, pk);
    r = verify_signture_ref_core(digest, sizeof digest, sig, pkx);

    pqc_free(pkx, sizeof *pkx);
    return r == 0 ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

/*
 * Fills the reference's GF(16) and F16[S] tables. snova_init() does this
 * lazily on first use behind an unsynchronised flag; calling it while the
 * family registers means it has already run before any thread can reach
 * keygen, sign or verify.
 */
void SNOVA_NS(init)(void)
{
    snova_init();
}

const pqc_sig_vtable_t SNOVA_NS(vtable) = {
    .algorithm_name     = SNOVA_VTABLE_NAME,
    .security_level     = SNOVA_SECURITY_LEVEL,
    .nist_standard      = SNOVA_STANDARD,
    .is_stateful        = 0,
    .public_key_size    = SNOVA_PUBLICKEYBYTES,
    .secret_key_size    = SNOVA_SECRETKEYBYTES,
    .max_signature_size = SNOVA_SIGBYTES,
    .keygen             = snova_level_keygen,
    .sign               = snova_level_sign,
    .verify             = snova_level_verify,
    .sign_stateful      = NULL,
    .stack_wipe_bytes   = PQC_STACK_WIPE_KIB(SNOVA_STACK_KIB),
};
