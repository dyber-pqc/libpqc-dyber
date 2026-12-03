/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * XMSS (eXtended Merkle Signature Scheme) - stateful hash-based
 * signature. RFC 8391 / NIST SP 800-208.
 *
 * XMSS is STATEFUL: each signing operation consumes a leaf index.
 * Re-using an index compromises security.
 *
 * Secret key layout (2573 bytes):
 *   [0..3]       leaf index (big-endian u32)
 *   [4..35]      SK_SEED (secret seed for WOTS key derivation)
 *   [36..67]     SK_PRF (secret key for randomized hashing)
 *   [68..99]     PUB_SEED (public seed)
 *   [100..131]   root (Merkle root, cached from keygen)
 *   [132..135]   tree height h
 *   [136..139]   OID (big-endian u32, RFC 8391 Section 8)
 *   [140..2572]  reserved for cached tree state
 *
 * Public key layout (68 bytes, RFC 8391 Section 4.1.7):
 *   [0..3]       OID (0x00000001 / 2 / 3 for XMSS-SHA2_10/16/20_256)
 *   [4..35]      root
 *   [36..67]     PUB_SEED
 *
 * Hashing follows RFC 8391 Section 5.1 (see wots.c) and the WOTS+ keys
 * are derived as NIST SP 800-208 requires, so keys and signatures
 * interoperate with other RFC 8391 / SP 800-208 implementations.
 * Versions up to 0.3.1 hashed without the toByte(t, 32) prefixes, put a
 * 4-byte index in H_msg and omitted the OID from the public key, so
 * their keys and signatures are not compatible with this version.
 * Reported by Ying Zhang (https://neuzhangy.github.io/).
 *
 * Signature layout:
 *   [0..3]       leaf index (big-endian u32)
 *   [4..35]      randomizer R (n bytes)
 *   [36..2179]   WOTS+ signature (len * n = 67 * 32 = 2144 bytes)
 *   [2180..]     authentication path (h * n bytes)
 */

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/sig/sig_internal.h"
#include "core/common/hash/sha2.h"
#include "core/common/hash/sha3.h"
#include "xmss.h"
#include "core/common/ct_check.h"

#define N PQC_XMSS_SHA2_N
#define LEN PQC_XMSS_WOTS_LEN

/* ------------------------------------------------------------------ */
/* Utility: big-endian u32 read/write                                   */
/* ------------------------------------------------------------------ */

static void xmss_store_u32(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val >> 24);
    dst[1] = (uint8_t)(val >> 16);
    dst[2] = (uint8_t)(val >> 8);
    dst[3] = (uint8_t)(val);
}

static uint32_t xmss_load_u32(const uint8_t *src)
{
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

/* ------------------------------------------------------------------ */
/* Hash functions for tree nodes                                        */
/* ------------------------------------------------------------------ */

/* RAND_HASH (RFC 8391 Algorithm 7): H(KEY, (left ^ BM_0) || (right ^ BM_1)) */
static void xmss_hash_h(uint8_t *out, const uint8_t *left,
                          const uint8_t *right, const uint8_t *pub_seed,
                          uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    uint8_t key[N], bm0[N], bm1[N];
    uint8_t tmp[2 * N];
    int i;

    /*
     * Vary the keyAndMask selector (word 7, offset 28) -- NOT the hash
     * address at offset 24, which aliases the tree index the caller has
     * set.  Using offset 24 here would collapse the key and both
     * bitmasks to a single pair per tree level instead of one per node,
     * which is what carries XMSS's multi-target second-preimage
     * argument.
     */
    xmss_addr_set_key_and_mask(addr, 0);
    xmss_prf(key, pub_seed, addr);
    xmss_addr_set_key_and_mask(addr, 1);
    xmss_prf(bm0, pub_seed, addr);
    xmss_addr_set_key_and_mask(addr, 2);
    xmss_prf(bm1, pub_seed, addr);

    for (i = 0; i < N; i++) {
        tmp[i] = left[i] ^ bm0[i];
        tmp[N + i] = right[i] ^ bm1[i];
    }

    xmss_core_hash(out, PQC_XMSS_HASH_PADDING_H, key, N, tmp, 2 * N);
}

/*
 * H_msg (RFC 8391 Algorithms 12 and 14):
 *   M' = H_msg(r || root || toByte(idx_sig, n), M)
 * The index is n = 32 bytes here, not 4.
 */
static void xmss_hash_message(uint8_t *out, const uint8_t *r,
                               const uint8_t *root, uint32_t idx,
                               const uint8_t *msg, size_t msglen)
{
    uint8_t key[3 * N];

    memcpy(key, r, N);
    memcpy(key + N, root, N);
    memset(key + 2 * N, 0, N);
    xmss_store_u32(key + 3 * N - 4, idx);
    xmss_core_hash(out, PQC_XMSS_HASH_PADDING_HASH, key, sizeof(key),
                   msg, msglen);
}

/* ------------------------------------------------------------------ */
/* L-tree: compress len WOTS public key values to one n-byte value.     */
/* RFC 8391 Section 4.1.5.                                              */
/* ------------------------------------------------------------------ */

static void xmss_ltree(uint8_t *out, const uint8_t *wots_pk,
                         const uint8_t *pub_seed,
                         uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    uint8_t buf[LEN * N];
    int num_nodes = LEN;
    int parent;
    uint32_t height = 0;
    int i;
    uint32_t leaf_idx;

    memcpy(buf, wots_pk, (size_t)LEN * N);

    /*
     * Setting the type zeroes offsets 16..31, so capture the leaf index
     * the caller established and restore it as the L-tree address.
     * Otherwise every leaf's L-tree runs under an identical address.
     */
    leaf_idx = xmss_addr_get_ots(addr);
    xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_LTREE);
    xmss_addr_set_ltree(addr, leaf_idx);

    while (num_nodes > 1) {
        xmss_addr_set_tree_height(addr, height);
        parent = 0;
        for (i = 0; i + 1 < num_nodes; i += 2) {
            xmss_addr_set_tree_index(addr, (uint32_t)(i / 2));
            xmss_hash_h(buf + (size_t)parent * N,
                         buf + (size_t)i * N,
                         buf + (size_t)(i + 1) * N,
                         pub_seed, addr);
            parent++;
        }
        /* If odd, copy the last node up */
        if (num_nodes % 2 == 1) {
            memcpy(buf + (size_t)parent * N,
                   buf + (size_t)(num_nodes - 1) * N, N);
            parent++;
        }
        num_nodes = parent;
        height++;
    }

    memcpy(out, buf, N);
}

/* ------------------------------------------------------------------ */
/* Compute a leaf node: L-tree(WOTS_PK(seed, pub_seed, addr))           */
/* ------------------------------------------------------------------ */

static void xmss_compute_leaf(uint8_t *leaf, const uint8_t *sk_seed,
                                const uint8_t *pub_seed, uint32_t idx,
                                uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    uint8_t wots_pk[LEN * N];

    xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_OTS);
    xmss_addr_set_ots(addr, idx);

    xmss_wots_keygen(wots_pk, sk_seed, pub_seed, addr);
    xmss_ltree(leaf, wots_pk, pub_seed, addr);
}

/* ------------------------------------------------------------------ */
/* Build Merkle tree and compute root + auth path for leaf at idx.      */
/* ------------------------------------------------------------------ */

/* Returns 0, or -1 (root zeroed) if memory allocation fails. */
static int xmss_treehash(uint8_t *root, uint8_t *auth_path,
                           const uint8_t *sk_seed, const uint8_t *pub_seed,
                           int h, uint32_t target_idx)
{
    uint32_t num_leaves = (uint32_t)1 << h;
    uint8_t *nodes = NULL;
    uint8_t addr[PQC_XMSS_ADDR_BYTES];
    uint32_t i;
    int level;
    uint32_t level_size;

    xmss_addr_zero(addr);

    nodes = (uint8_t *)pqc_calloc((size_t)num_leaves, N);
    if (!nodes) {
        memset(root, 0, N);
        return -1;
    }

    /* Compute all leaves */
    for (i = 0; i < num_leaves; i++) {
        xmss_compute_leaf(nodes + (size_t)i * N, sk_seed, pub_seed, i, addr);
    }

    /* Extract auth path and build tree bottom-up */
    level_size = num_leaves;
    for (level = 0; level < h; level++) {
        uint32_t parent_count = level_size / 2;
        uint8_t *parents;
        uint32_t target_at_level = target_idx >> level;
        uint32_t sibling = target_at_level ^ 1;

        /* Copy sibling to auth path */
        if (auth_path && sibling < level_size) {
            memcpy(auth_path + (size_t)level * N,
                   nodes + (size_t)sibling * N, N);
        }

        parents = (uint8_t *)pqc_calloc((size_t)parent_count, N);
        if (!parents) {
            pqc_free(nodes, (size_t)level_size * N);
            memset(root, 0, N);
            return -1;
        }

        xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_TREE);
        xmss_addr_set_tree_height(addr, (uint32_t)level);

        for (i = 0; i < parent_count; i++) {
            xmss_addr_set_tree_index(addr, i);
            xmss_hash_h(parents + (size_t)i * N,
                         nodes + (size_t)(2 * i) * N,
                         nodes + (size_t)(2 * i + 1) * N,
                         pub_seed, addr);
        }

        pqc_free(nodes, (size_t)level_size * N);
        nodes = parents;
        level_size = parent_count;
    }

    memcpy(root, nodes, N);
    pqc_free(nodes, N);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Key generation                                                       */
/* ------------------------------------------------------------------ */

static pqc_status_t xmss_keygen_impl(uint8_t *pk, uint8_t *sk, int h,
                                       uint32_t oid)
{
    uint8_t sk_seed[N], sk_prf[N], pub_seed[N], root[N];
    pqc_status_t rc;

    if (pqc_randombytes(sk_seed, N) != PQC_OK ||
        pqc_randombytes(sk_prf, N) != PQC_OK ||
        pqc_randombytes(pub_seed, N) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
        goto out;
    }

    /* Compute tree root. On allocation failure the root would be zero,
     * a public key that commits to nothing: refuse instead. */
    if (xmss_treehash(root, NULL, sk_seed, pub_seed, h, 0) != 0) {
        rc = PQC_ERROR_ALLOC;
        goto out;
    }

    /* Build secret key */
    xmss_store_u32(sk + 0, 0);           /* idx = 0 */
    memcpy(sk + 4, sk_seed, N);          /* SK_SEED */
    memcpy(sk + 36, sk_prf, N);          /* SK_PRF */
    memcpy(sk + 68, pub_seed, N);        /* PUB_SEED */
    memcpy(sk + 100, root, N);           /* root */
    xmss_store_u32(sk + 132, (uint32_t)h); /* tree height */
    xmss_store_u32(sk + 136, oid);         /* OID */
    /* Remainder is zeroed (reserved for cached state) */
    memset(sk + 140, 0, PQC_XMSS_SHA2_256_SECRETKEYBYTES - 140);

    /* Build public key: OID || root || SEED */
    xmss_store_u32(pk + 0, oid);
    memcpy(pk + 4, root, N);
    memcpy(pk + 4 + N, pub_seed, N);
    rc = PQC_OK;

out:
    pqc_memzero(sk_seed, N);
    pqc_memzero(sk_prf, N);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Stateful signing                                                     */
/* ------------------------------------------------------------------ */

static pqc_status_t xmss_sign_stateful_impl(uint8_t *sig, size_t *siglen,
                                              const uint8_t *msg, size_t msglen,
                                              uint8_t *sk, int h,
                                              uint32_t oid)
{
    uint32_t idx = xmss_load_u32(sk);
    const uint8_t *sk_seed = sk + 4;
    const uint8_t *sk_prf = sk + 36;
    const uint8_t *pub_seed = sk + 68;
    uint32_t num_leaves = (uint32_t)1 << h;
    uint8_t R[N];
    uint8_t msg_hash[N];
    uint8_t addr[PQC_XMSS_ADDR_BYTES];
    size_t pos;

    /*
     * A key for another parameter set, or one generated by 0.3.1 or
     * earlier (no OID stored, and a root computed with the old hashing),
     * would yield signatures that cannot verify while still consuming a
     * one-time key.  Refuse it.
     */
    if (xmss_load_u32(sk + 136) != oid ||
        xmss_load_u32(sk + 132) != (uint32_t)h) {
        return PQC_ERROR_INVALID_KEY;
    }

    if (idx >= num_leaves) {
        return PQC_ERROR_STATE_EXHAUSTED;
    }

    /* r = PRF(SK_PRF, toByte(idx_sig, 32))  (RFC 8391 Algorithm 12) */
    {
        uint8_t idx_buf[32];
        memset(idx_buf, 0, 32);
        xmss_store_u32(idx_buf + 28, idx);
        xmss_core_hash(R, PQC_XMSS_HASH_PADDING_PRF, sk_prf, N,
                       idx_buf, sizeof(idx_buf));
    }

    /* M' = H_msg(r || root || toByte(idx_sig, n), M) */
    xmss_hash_message(msg_hash, R, sk + 100 /* root */, idx, msg, msglen);
    /* R is written into the signature, the root is the public key and idx
     * is in the signature, so msg_hash is a function of public values: the
     * verifier computes the same one. WOTS+ branches on its digits. */
    PQC_CT_DECLASSIFY(msg_hash, N);

    /* Build signature */
    pos = 0;

    /* Leaf index (4 bytes) */
    xmss_store_u32(sig + pos, idx);
    pos += 4;

    /* Randomizer R (n bytes) */
    memcpy(sig + pos, R, N);
    pos += N;

    /* Authentication path (h * n bytes), computed before the one-time
     * signature: building the tree is the only step that can fail
     * (allocation), and failing after the WOTS+ signature was written
     * would leave a one-time signature for an index whose state was not
     * advanced. */
    {
        uint8_t root_check[N];
        if (xmss_treehash(root_check, sig + pos + (size_t)LEN * N,
                          sk_seed, pub_seed, h, idx) != 0)
            return PQC_ERROR_ALLOC;
    }

    /* WOTS+ signature (len * n bytes) */
    xmss_addr_zero(addr);
    xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_OTS);
    xmss_addr_set_ots(addr, idx);
    xmss_wots_sign(sig + pos, msg_hash, sk_seed, pub_seed, addr);
    pos += (size_t)LEN * N;
    pos += (size_t)h * N;   /* the authentication path, written above */

    *siglen = pos;

    /* Advance state */
    xmss_store_u32(sk, idx + 1);

    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* Verification                                                         */
/* ------------------------------------------------------------------ */

static pqc_status_t xmss_verify_impl(const uint8_t *msg, size_t msglen,
                                       const uint8_t *sig, size_t siglen,
                                       const uint8_t *pk, int h,
                                       uint32_t oid)
{
    const uint8_t *pk_root = pk + 4;
    const uint8_t *pub_seed = pk + 4 + N;
    uint32_t idx;
    const uint8_t *R;
    const uint8_t *wots_sig;
    const uint8_t *auth_path;
    uint8_t msg_hash[N];
    uint8_t wots_pk[LEN * N];
    uint8_t leaf[N];
    uint8_t node[N];
    uint8_t addr[PQC_XMSS_ADDR_BYTES];
    int level;
    size_t expected;

    /*
     * The signature length is attacker-controlled.  Validate it before
     * reading any of the fixed-offset fields below, otherwise a short
     * buffer is read far past its end.
     */
    expected = 4 + (size_t)N + (size_t)LEN * N + (size_t)h * N;
    if (siglen != expected) {
        return PQC_ERROR_VERIFICATION_FAILED;
    }

    /* The OID fixes the parameter set; a key for another one is INVALID. */
    if (xmss_load_u32(pk) != oid) {
        return PQC_ERROR_VERIFICATION_FAILED;
    }

    /* Parse signature */
    idx = xmss_load_u32(sig);
    R = sig + 4;
    wots_sig = sig + 4 + N;
    auth_path = sig + 4 + N + (size_t)LEN * N;

    /* Check leaf index range */
    if (idx >= ((uint32_t)1 << h)) {
        return PQC_ERROR_VERIFICATION_FAILED;
    }

    /* M' = H_msg(r || root || toByte(idx_sig, n), M)  (Algorithm 14) */
    xmss_hash_message(msg_hash, R, pk_root, idx, msg, msglen);

    /* Compute WOTS+ public key from signature */
    xmss_addr_zero(addr);
    xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_OTS);
    xmss_addr_set_ots(addr, idx);
    xmss_wots_pk_from_sig(wots_pk, wots_sig, msg_hash, pub_seed, addr);

    /* L-tree to compress WOTS pk to leaf */
    xmss_ltree(leaf, wots_pk, pub_seed, addr);

    /* Walk up the tree using authentication path */
    memcpy(node, leaf, N);
    xmss_addr_set_type(addr, PQC_XMSS_ADDR_TYPE_TREE);

    for (level = 0; level < h; level++) {
        xmss_addr_set_tree_height(addr, (uint32_t)level);
        xmss_addr_set_tree_index(addr, idx >> 1);

        if (idx % 2 == 0) {
            xmss_hash_h(node, node, auth_path + (size_t)level * N,
                         pub_seed, addr);
        } else {
            xmss_hash_h(node, auth_path + (size_t)level * N, node,
                         pub_seed, addr);
        }
        idx >>= 1;
    }

    /* Compare computed root with public key root */
    if (pqc_memcmp_ct(node, pk_root, N) != 0) {
        return PQC_ERROR_VERIFICATION_FAILED;
    }

    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* Secret key index access, for pqc_sig_stateful_* (sig_stateful.c).    */
/* The index is that of the next unused WOTS+ key.  A key stored by a   */
/* reservation can hold 2^h: valid, and exhausted.                      */
/* ------------------------------------------------------------------ */

static pqc_status_t xmss_sk_get_index_impl(const uint8_t *sk, int h,
                                           uint32_t oid, uint64_t *index,
                                           uint64_t *max_signatures)
{
    const uint32_t num_leaves = (uint32_t)1 << h;
    uint32_t idx;

    if (xmss_load_u32(sk + 136) != oid ||
        xmss_load_u32(sk + 132) != (uint32_t)h) {
        return PQC_ERROR_INVALID_KEY;
    }
    idx = xmss_load_u32(sk);
    if (idx > num_leaves) {
        return PQC_ERROR_INVALID_KEY;
    }
    *index = idx;
    *max_signatures = num_leaves;
    return PQC_OK;
}

static pqc_status_t xmss_sk_set_index_impl(uint8_t *sk, int h, uint64_t index)
{
    if (index > ((uint64_t)1 << h)) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }
    xmss_store_u32(sk, (uint32_t)index);
    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* Per-height dispatch                                                  */
/* ------------------------------------------------------------------ */

#define XMSS_DEFINE_OPS(name, height, oid)                                   \
static pqc_status_t name##_keygen(uint8_t *pk, uint8_t *sk)                  \
{ return xmss_keygen_impl(pk, sk, (height), (oid)); }                       \
                                                                              \
static pqc_status_t name##_verify(const uint8_t *msg, size_t msglen,         \
                                   const uint8_t *sig, size_t siglen,         \
                                   const uint8_t *pk)                         \
{ return xmss_verify_impl(msg, msglen, sig, siglen, pk, (height), (oid)); } \
                                                                              \
static pqc_status_t name##_sign_stateful(uint8_t *sig, size_t *siglen,       \
                                          const uint8_t *msg, size_t msglen,  \
                                          uint8_t *sk)                        \
{ return xmss_sign_stateful_impl(sig, siglen, msg, msglen, sk, (height),    \
                                 (oid)); }                                    \
                                                                              \
static pqc_status_t name##_sk_get_index(const uint8_t *sk, uint64_t *index,  \
                                         uint64_t *max_signatures)            \
{ return xmss_sk_get_index_impl(sk, (height), (oid), index,                 \
                                max_signatures); }                            \
                                                                              \
static pqc_status_t name##_sk_set_index(uint8_t *sk, uint64_t index)         \
{ return xmss_sk_set_index_impl(sk, (height), index); }

XMSS_DEFINE_OPS(xmss_sha2_10_256, 10, PQC_XMSS_OID_SHA2_10_256)
XMSS_DEFINE_OPS(xmss_sha2_16_256, 16, PQC_XMSS_OID_SHA2_16_256)
XMSS_DEFINE_OPS(xmss_sha2_20_256, 20, PQC_XMSS_OID_SHA2_20_256)

/* ------------------------------------------------------------------ */
/* Vtables                                                              */
/* ------------------------------------------------------------------ */

static const pqc_sig_vtable_t xmss_sha2_10_256_vtable = {
    .algorithm_name     = PQC_SIG_XMSS_SHA2_10_256,
    .security_level     = PQC_SECURITY_LEVEL_1,
    .nist_standard      = "NIST SP 800-208",
    .is_stateful        = 1,
    .public_key_size    = PQC_XMSS_SHA2_256_PUBLICKEYBYTES,
    .secret_key_size    = PQC_XMSS_SHA2_256_SECRETKEYBYTES,
    .max_signature_size = PQC_XMSS_SHA2_10_256_SIGBYTES,
    .keygen         = xmss_sha2_10_256_keygen,
    .sign           = NULL,
    .verify         = xmss_sha2_10_256_verify,
    .sign_stateful  = xmss_sha2_10_256_sign_stateful,
    .sk_get_index   = xmss_sha2_10_256_sk_get_index,
    .sk_set_index   = xmss_sha2_10_256_sk_set_index,
};

static const pqc_sig_vtable_t xmss_sha2_16_256_vtable = {
    .algorithm_name     = PQC_SIG_XMSS_SHA2_16_256,
    .security_level     = PQC_SECURITY_LEVEL_1,
    .nist_standard      = "NIST SP 800-208",
    .is_stateful        = 1,
    .public_key_size    = PQC_XMSS_SHA2_256_PUBLICKEYBYTES,
    .secret_key_size    = PQC_XMSS_SHA2_256_SECRETKEYBYTES,
    .max_signature_size = PQC_XMSS_SHA2_16_256_SIGBYTES,
    .keygen         = xmss_sha2_16_256_keygen,
    .sign           = NULL,
    .verify         = xmss_sha2_16_256_verify,
    .sign_stateful  = xmss_sha2_16_256_sign_stateful,
    .sk_get_index   = xmss_sha2_16_256_sk_get_index,
    .sk_set_index   = xmss_sha2_16_256_sk_set_index,
};

static const pqc_sig_vtable_t xmss_sha2_20_256_vtable = {
    .algorithm_name     = PQC_SIG_XMSS_SHA2_20_256,
    .security_level     = PQC_SECURITY_LEVEL_1,
    .nist_standard      = "NIST SP 800-208",
    .is_stateful        = 1,
    .public_key_size    = PQC_XMSS_SHA2_256_PUBLICKEYBYTES,
    .secret_key_size    = PQC_XMSS_SHA2_256_SECRETKEYBYTES,
    .max_signature_size = PQC_XMSS_SHA2_20_256_SIGBYTES,
    .keygen         = xmss_sha2_20_256_keygen,
    .sign           = NULL,
    .verify         = xmss_sha2_20_256_verify,
    .sign_stateful  = xmss_sha2_20_256_sign_stateful,
    .sk_get_index   = xmss_sha2_20_256_sk_get_index,
    .sk_set_index   = xmss_sha2_20_256_sk_set_index,
};

/* ------------------------------------------------------------------ */
/* Registration                                                         */
/* ------------------------------------------------------------------ */

int pqc_sig_xmss_register(void)
{
    int rc = 0;
    rc |= pqc_sig_add_vtable(&xmss_sha2_10_256_vtable);
    rc |= pqc_sig_add_vtable(&xmss_sha2_16_256_vtable);
    rc |= pqc_sig_add_vtable(&xmss_sha2_20_256_vtable);
    return rc;
}
