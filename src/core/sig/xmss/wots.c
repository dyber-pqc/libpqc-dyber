/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * XMSS - WOTS+ one-time signature.
 * RFC 8391 Section 3.
 *
 * WOTS+ with w=16 uses chains of length 15.  Each 4-bit nibble of the
 * message hash indexes a chain position.  The public key is the
 * concatenation of all chain endpoints, compressed via L-tree.
 *
 * Hash functions (RFC 8391 Section 5.1, SHA2 with n = 32, and
 * NIST SP 800-208 Section 5.1 for PRF_keygen):
 *
 *   F(KEY, M)          = SHA-256(toByte(0, 32) || KEY || M)
 *   H(KEY, M)          = SHA-256(toByte(1, 32) || KEY || M)
 *   H_msg(KEY, M)      = SHA-256(toByte(2, 32) || KEY || M)
 *   PRF(KEY, M)        = SHA-256(toByte(3, 32) || KEY || M)
 *   PRF_keygen(KEY, M) = SHA-256(toByte(4, 32) || KEY || M)
 *
 * Versions up to 0.3.1 left out the toByte(t, 32) prefix, so their keys
 * and signatures did not interoperate with RFC 8391.  Reported by Ying
 * Zhang (https://neuzhangy.github.io/).
 */

#include <string.h>
#include <stdint.h>
#include "xmss.h"
#include "pqc/common.h"
#include "core/common/hash/sha2.h"

#define N PQC_XMSS_SHA2_N
#define W PQC_XMSS_WOTS_W
#define LEN PQC_XMSS_WOTS_LEN
#define LEN1 PQC_XMSS_WOTS_LEN1
#define LEN2 PQC_XMSS_WOTS_LEN2

/* ------------------------------------------------------------------ */
/* Core hash: SHA-256(toByte(padding, 32) || KEY || M)                  */
/* ------------------------------------------------------------------ */

void xmss_core_hash(uint8_t *out, uint32_t padding,
                    const uint8_t *key, size_t keylen,
                    const uint8_t *m, size_t mlen)
{
    pqc_sha256_ctx ctx;
    uint8_t pad[32];

    memset(pad, 0, sizeof(pad));
    pad[28] = (uint8_t)(padding >> 24);
    pad[29] = (uint8_t)(padding >> 16);
    pad[30] = (uint8_t)(padding >> 8);
    pad[31] = (uint8_t)(padding);

    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, pad, sizeof(pad));
    pqc_sha256_update(&ctx, key, keylen);
    pqc_sha256_update(&ctx, m, mlen);
    pqc_sha256_final(&ctx, out);
    /* key may be SK_SEED or SK_PRF, and m a (masked) WOTS+ chain value. */
    pqc_memzero(&ctx, sizeof ctx);
}

/* ------------------------------------------------------------------ */
/* PRF(SEED, ADRS): the per-hash keys and bitmasks (RFC 8391 Alg. 2, 7) */
/* ------------------------------------------------------------------ */

void xmss_prf(uint8_t *out, const uint8_t *seed,
              const uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    xmss_core_hash(out, PQC_XMSS_HASH_PADDING_PRF, seed, N,
                   addr, PQC_XMSS_ADDR_BYTES);
}

/* ------------------------------------------------------------------ */
/* WOTS+ chain secret: PRF_keygen(SK_SEED, PUB_SEED || ADRS)            */
/*                                                                      */
/* NIST SP 800-208 Section 7.2.1 (XMSS) requires this derivation; ADRS  */
/* is the OTS address with the chain address set and the hash address  */
/* and keyAndMask zero.  It is also what the XMSS reference             */
/* implementation uses, so a key generated from the same seeds matches  */
/* other SP 800-208 implementations.                                    */
/* ------------------------------------------------------------------ */

static void xmss_wots_chain_secret(uint8_t *out, const uint8_t *sk_seed,
                                    const uint8_t *pub_seed,
                                    const uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    uint8_t buf[N + PQC_XMSS_ADDR_BYTES];

    memcpy(buf, pub_seed, N);
    memcpy(buf + N, addr, PQC_XMSS_ADDR_BYTES);
    xmss_core_hash(out, PQC_XMSS_HASH_PADDING_PRF_KEYGEN, sk_seed, N,
                   buf, sizeof(buf));
}

/* ------------------------------------------------------------------ */
/* F(KEY, M XOR BM) for the WOTS+ chain function (RFC 8391 Alg. 2).     */
/* ------------------------------------------------------------------ */

static void xmss_hash_f(uint8_t *out, const uint8_t *in,
                          const uint8_t *pub_seed,
                          uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    uint8_t key[N];
    uint8_t bitmask[N];

    /*
     * Generate key and bitmask from pub_seed and ADRS.
     * The keyAndMask selector is word 7 (offset 28), which is distinct
     * from the chain position at offset 24 that the caller has set.
     */
    xmss_addr_set_key_and_mask(addr, 0);
    xmss_prf(key, pub_seed, addr);
    xmss_addr_set_key_and_mask(addr, 1);
    xmss_prf(bitmask, pub_seed, addr);

    /* F(key, in XOR bitmask) */
    {
        uint8_t tmp[N];
        int i;
        for (i = 0; i < N; i++) {
            tmp[i] = in[i] ^ bitmask[i];
        }
        xmss_core_hash(out, PQC_XMSS_HASH_PADDING_F, key, N, tmp, N);
        /* in ^ bitmask, with bitmask public: an intermediate chain value */
        pqc_memzero(tmp, sizeof tmp);
    }
}

/* ------------------------------------------------------------------ */
/* Chain function: apply F iteratively from start to start+steps.       */
/* ------------------------------------------------------------------ */

static void xmss_chain(uint8_t *out, const uint8_t *in,
                         int start, int steps,
                         const uint8_t *pub_seed,
                         uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    int i;
    memcpy(out, in, N);
    for (i = start; i < start + steps && i < W - 1; i++) {
        xmss_addr_set_hash(addr, (uint32_t)i);
        xmss_hash_f(out, out, pub_seed, addr);
    }
}

/* ------------------------------------------------------------------ */
/* Compute base-w representation of message (4-bit nibbles for w=16).   */
/* Also appends checksum.                                               */
/* ------------------------------------------------------------------ */

static void wots_base_w(int *basew, const uint8_t *msg_hash)
{
    int i;
    uint32_t csum = 0;

    /* Message nibbles (len1 = 64 for n=32, w=16) */
    for (i = 0; i < LEN1; i++) {
        if (i % 2 == 0) {
            basew[i] = (msg_hash[i / 2] >> 4) & 0x0F;
        } else {
            basew[i] = msg_hash[i / 2] & 0x0F;
        }
        csum += (uint32_t)(W - 1 - basew[i]);
    }

    /*
     * Checksum in base w (len2 = 3), RFC 8391 Algorithm 5.
     *
     * csum is left-shifted by (8 - ((len2 * lg(w)) % 8)) = 4 bits for
     * byte alignment, then serialised as len2_bytes = 2 bytes and read
     * back as the top len2 nibbles.  For a 2-byte value those nibbles
     * sit at shifts 12, 8 and 4 -- extracting at 8, 4, 0 instead would
     * discard the most significant checksum nibble and force the final
     * chain to a constant zero.
     */
    csum <<= 4; /* left-shift for alignment */
    for (i = 0; i < LEN2; i++) {
        basew[LEN1 + i] = (int)((csum >> (4 * (LEN2 - i))) & 0x0F);
    }
}

/* ------------------------------------------------------------------ */
/* WOTS+ Key generation                                                 */
/* ------------------------------------------------------------------ */

void xmss_wots_keygen(uint8_t *pk, const uint8_t *seed,
                       const uint8_t *pub_seed,
                       uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    int i;
    uint8_t sk_chain[N];

    /*
     * The caller has already set the type to OTS *and* the leaf index
     * (offset 16).  Re-setting the type here would memset offsets
     * 16..31 and wipe that index, so every leaf in the tree would
     * derive an identical WOTS+ key -- destroying the one-time
     * property that XMSS depends on.
     */

    for (i = 0; i < LEN; i++) {
        xmss_addr_set_chain(addr, (uint32_t)i);
        xmss_addr_set_hash(addr, 0);
        /*
         * Reset keyAndMask before deriving the chain secret.  xmss_hash_f
         * leaves it at 1, and a chain whose base-w digit is 0 performs no
         * hash steps at all -- so without this reset the address fed to
         * the PRF depends on how many steps the *previous* chain took,
         * which differs between key generation (always w-1 steps) and
         * signing (digit-many steps).  That makes the derived secret, and
         * hence the chain, disagree between the two.
         */
        xmss_addr_set_key_and_mask(addr, 0);

        /* sk[i] = PRF_keygen(SK_SEED, PUB_SEED || ADRS) */
        xmss_wots_chain_secret(sk_chain, seed, pub_seed, addr);

        /* pk[i] = chain(sk[i], 0, w-1) */
        xmss_chain(pk + (size_t)i * N, sk_chain, 0, W - 1, pub_seed, addr);
    }

    pqc_memzero(sk_chain, N);
}

/* ------------------------------------------------------------------ */
/* WOTS+ Sign                                                           */
/* ------------------------------------------------------------------ */

void xmss_wots_sign(uint8_t *sig, const uint8_t *msg,
                     const uint8_t *seed, const uint8_t *pub_seed,
                     uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    int basew[LEN];
    uint8_t sk_chain[N];
    int i;

    wots_base_w(basew, msg);

    /* Type and leaf index are set by the caller; see xmss_wots_keygen. */

    for (i = 0; i < LEN; i++) {
        xmss_addr_set_chain(addr, (uint32_t)i);
        xmss_addr_set_hash(addr, 0);
        /* See the note in xmss_wots_keygen. */
        xmss_addr_set_key_and_mask(addr, 0);

        xmss_wots_chain_secret(sk_chain, seed, pub_seed, addr);
        xmss_chain(sig + (size_t)i * N, sk_chain, 0, basew[i], pub_seed, addr);
    }

    pqc_memzero(sk_chain, N);
}

/* ------------------------------------------------------------------ */
/* WOTS+ Verify (compute pk from sig)                                   */
/* ------------------------------------------------------------------ */

void xmss_wots_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const uint8_t *pub_seed,
                             uint8_t addr[PQC_XMSS_ADDR_BYTES])
{
    int basew[LEN];
    int i;

    wots_base_w(basew, msg);

    /* Type and leaf index are set by the caller; see xmss_wots_keygen. */

    for (i = 0; i < LEN; i++) {
        xmss_addr_set_chain(addr, (uint32_t)i);
        xmss_chain(pk + (size_t)i * N, sig + (size_t)i * N,
                    basew[i], W - 1 - basew[i], pub_seed, addr);
    }
}
