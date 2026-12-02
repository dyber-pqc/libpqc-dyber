/*
 * Vendored from the Classic McEliece round-4 reference implementation
 * (https://classic.mceliece.org, mceliece-20221023.tar.gz,
 * Reference_Implementation/kem/mceliece6960119), which is in the public domain.
 * Changes for libpqc-dyber: key generation keeps its large buffers
 * (up to 1.7 MB) on the heap instead of the stack and without VLAs,
 * an RNG failure is returned instead of ignored, controlbits.c and
 * int32_sort.h shift and subtract in uint32_t where int32_t would
 * overflow, gf.c, pk_gen.c and controlbits.c pass masks and bits
 * through a value barrier so that clang keeps them branch-free, and
 * SHAKE256, the RNG and crypto_declassify come from the library.
 * See ../../README.md.
 */
#include "operations.h"

#include "controlbits.h"
#include "randombytes.h"
#include "crypto_hash.h"
#include "encrypt.h"
#include "decrypt.h"
#include "params.h"
#include "sk_gen.h"
#include "pk_gen.h"
#include "util.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/common.h"

/* check if the padding bits of pk are all zero */
static int check_pk_padding(const unsigned char * pk)
{
	unsigned char b;
	int i, ret;

	b = 0;
	for (i = 0; i < PK_NROWS; i++)
		b |= pk[i*PK_ROW_BYTES + PK_ROW_BYTES-1];

	b >>= (PK_NCOLS % 8);
	b -= 1;
	b >>= 7;
	ret = b;

	return ret-1;
}

int crypto_kem_enc(
       unsigned char *c,
       unsigned char *key,
       const unsigned char *pk
)
{
	unsigned char e[ SYS_N/8 ];
	unsigned char one_ec[ 1 + SYS_N/8 + SYND_BYTES ] = {1};
	unsigned char mask;
	int i, padding_ok;

	//

	padding_ok = check_pk_padding(pk);

	if (encrypt(c, pk, e) != 0)
		return -2;

	memcpy(one_ec + 1, e, SYS_N/8);
	memcpy(one_ec + 1 + SYS_N/8, c, SYND_BYTES);

	crypto_hash_32b(key, one_ec, sizeof(one_ec));

	// clear outputs (set to all 0's) if padding bits are not all zero

	mask = padding_ok;
	mask ^= 0xFF;

	for (i = 0; i < SYND_BYTES; i++)
		c[i] &= mask;

	for (i = 0; i < 32; i++)
		key[i] &= mask;

	return padding_ok;
}

/* check if the padding bits of c are all zero */
static int check_c_padding(const unsigned char * c)
{
	unsigned char b;
	int ret;

	b = c[ SYND_BYTES-1 ] >> (PK_NROWS % 8);
	b -= 1;
	b >>= 7;
	ret = b;

	return ret-1;
}

int crypto_kem_dec(
       unsigned char *key,
       const unsigned char *c,
       const unsigned char *sk
)
{
	int i, padding_ok;

	unsigned char mask;
	unsigned char ret_decrypt = 0;

	uint16_t m;

	unsigned char e[ SYS_N/8 ];
	unsigned char preimage[ 1 + SYS_N/8 + SYND_BYTES ];
	unsigned char *x = preimage;
	const unsigned char *s = sk + 40 + IRR_BYTES + COND_BYTES;

	//

	padding_ok = check_c_padding(c);

	ret_decrypt = decrypt(e, sk + 40, c);

	m = ret_decrypt;
	m -= 1;
	m >>= 8;

	*x++ = m & 1;
	for (i = 0; i < SYS_N/8; i++) 
		*x++ = (~m & s[i]) | (m & e[i]);

	for (i = 0; i < SYND_BYTES; i++) 
		*x++ = c[i];

	crypto_hash_32b(key, preimage, sizeof(preimage)); 

	// clear outputs (set to all 1's) if padding bits are not all zero

	mask = padding_ok;

	for (i = 0; i < 32; i++)
		key[i] |= mask;

	return padding_ok;
}

/* libpqc-dyber: key generation's large buffers, kept off the stack. */
struct keygen_ws
{
	unsigned char r[ SYS_N/8 + (1 << GFBITS)*sizeof(uint32_t) + SYS_T*2 + 32 ];
	uint32_t perm[ 1 << GFBITS ]; // random permutation as 32-bit integers
	int16_t pi[ 1 << GFBITS ]; // random permutation
	uint64_t buf[ 1 << GFBITS ]; // for pk_gen
	unsigned char mat[ PK_NROWS * (SYS_N/8) ]; // for pk_gen
	int32_t temp[ 2 * (1 << GFBITS) ]; // for controlbitsfrompermutation
	int16_t pi_test[ 1 << GFBITS ]; // for controlbitsfrompermutation
};

int crypto_kem_keypair
(
       unsigned char *pk,
       unsigned char *sk 
)
{
	int i;
	unsigned char seed[ 33 ] = {64};
	struct keygen_ws *ws;
	unsigned char *rp, *skp;

	gf f[ SYS_T ]; // element in GF(2^mt)
	gf irr[ SYS_T ]; // Goppa polynomial

	ws = malloc(sizeof *ws);
	if (ws == NULL)
		return -3;

	if (randombytes(seed+1, 32) != 0)
	{
		free(ws);
		return -2;
	}

	while (1)
	{
		rp = &ws->r[ sizeof(ws->r)-32 ];
		skp = sk;

		// expanding and updating the seed

		shake(ws->r, sizeof(ws->r), seed, 33);
		memcpy(skp, seed+1, 32);
		skp += 32 + 8;
		memcpy(seed+1, &ws->r[ sizeof(ws->r)-32 ], 32);

		// generating irreducible polynomial

		rp -= sizeof(f); 

		for (i = 0; i < SYS_T; i++) 
			f[i] = load_gf(rp + i*2); 

		if (genpoly_gen(irr, f)) 
			continue;

		for (i = 0; i < SYS_T; i++)
			store_gf(skp + i*2, irr[i]);

		skp += IRR_BYTES;

		// generating permutation

		rp -= sizeof(ws->perm);

		for (i = 0; i < (1 << GFBITS); i++) 
			ws->perm[i] = load4(rp + i*4); 

		if (pk_gen(pk, skp - IRR_BYTES, ws->perm, ws->pi, ws->buf, ws->mat))
			continue;

		controlbitsfrompermutation(skp, ws->pi, GFBITS, 1 << GFBITS, ws->temp, ws->pi_test);
		skp += COND_BYTES;

		// storing the random string s

		rp -= SYS_N/8;
		memcpy(skp, rp, SYS_N/8);

		// storing positions of the 32 pivots

		store8(sk + 32, 0xFFFFFFFF);

		break;
	}

	pqc_memzero(ws, sizeof *ws);
	free(ws);

	return 0;
}

