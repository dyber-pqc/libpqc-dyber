/*
 * Vendored from the CROSS reference implementation, version 2.2
 * (https://github.com/CROSS-signature/CROSS-implementation, tag v2.2,
 * commit b2a84251c838), which is in the public domain (CC0-1.0).
 * Changes for libpqc-dyber: SHAKE and the RNG come from the library
 * (sha3.h, randombytes.h); CROSS.c keeps the per-round arrays on the
 * heap, reports RNG and allocation failures, and does not assert on
 * signature contents; fixed-size arrays replace the VLAs;
 * PQC_CT_DECLASSIFY marks public values for ctgrind, and
 * RESTR_TO_VAL keeps its shift count behind a value barrier. The
 * algorithm and its output are unchanged. See ../README.md.
 */
/**
 *
 * Reference ISO-C11 Implementation of CROSS.
 *
 * @version 2.2 (July 2025)
 *
 * Authors listed in alphabetical order:
 * 
 * @author: Alessandro Barenghi <alessandro.barenghi@polimi.it>
 * @author: Marco Gianvecchio <marco.gianvecchio@mail.polimi.it>
 * @author: Patrick Karl <patrick.karl@tum.de>
 * @author: Gerardo Pelosi <gerardo.pelosi@polimi.it>
 * @author: Jonas Schupp <jonas.schupp@tum.de>
 * 
 * 
 * This code is hereby placed in the public domain.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS ''AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 * OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
 * EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 **/

#pragma once

#include <stdint.h>

#include "pack_unpack.h"
#include "parameters.h"

/* Public key: the parity check matrix is shrunk to a seed, syndrome
 * represented in full */
typedef struct {
   uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES];
   uint8_t s[DENSELY_PACKED_FP_SYN_SIZE];
} pk_t;

/* Private key: just a single seed*/
typedef struct {
   uint8_t seed_sk[KEYPAIR_SEED_LENGTH_BYTES];
} sk_t;

typedef struct {
  uint8_t y[DENSELY_PACKED_FP_VEC_SIZE];
#if defined(RSDP)
  uint8_t v_bar[DENSELY_PACKED_FZ_VEC_SIZE];
#elif defined(RSDPG)
  uint8_t v_G_bar[DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE];
#endif
} resp_0_t;

/* Signature: */
typedef struct {
   uint8_t salt[SALT_LENGTH_BYTES];
   uint8_t digest_cmt[HASH_DIGEST_LENGTH];
   uint8_t digest_chall_2[HASH_DIGEST_LENGTH];
#if defined(NO_TREES)   
   uint8_t path[W*SEED_LENGTH_BYTES];
   uint8_t proof[W*HASH_DIGEST_LENGTH];
#else
   /*Seed tree paths storage*/
   uint8_t path[TREE_NODES_TO_STORE*SEED_LENGTH_BYTES];
   /*Merkle tree proof field.*/
   uint8_t proof[HASH_DIGEST_LENGTH*TREE_NODES_TO_STORE];
#endif
   uint8_t resp_1[T-W][HASH_DIGEST_LENGTH];
   resp_0_t resp_0[T-W];
} CROSS_sig_t;


/* libpqc-dyber: returns 0, or -2 if the RNG fails */
int CROSS_keygen(sk_t *SK,
                 pk_t *PK);

/* libpqc-dyber: returns 0, -1 if out of memory, -2 if the RNG fails */
int CROSS_sign(const sk_t * const SK,
                const char * const m,
                const uint64_t mlen,
                CROSS_sig_t * const sig);

/* verify returns 1 if signature is ok, 0 otherwise
 * (libpqc-dyber: and -1 if out of memory) */
int CROSS_verify(const pk_t * const PK,
                 const char * const m,
                 const uint64_t mlen,
                 const CROSS_sig_t * const sig);
