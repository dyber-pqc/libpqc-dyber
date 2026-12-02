/*
 * Vendored from the Classic McEliece round-4 reference implementation
 * (https://classic.mceliece.org, mceliece-20221023.tar.gz,
 * Reference_Implementation/kem/mceliece6688128), which is in the public domain.
 * Changes for libpqc-dyber: key generation keeps its large buffers
 * (up to 1.7 MB) on the heap instead of the stack and without VLAs,
 * an RNG failure is returned instead of ignored, controlbits.c and
 * int32_sort.h shift and subtract in uint32_t where int32_t would
 * overflow, gf.c, pk_gen.c and controlbits.c pass masks and bits
 * through a value barrier so that clang keeps them branch-free, and
 * SHAKE256, the RNG and crypto_declassify come from the library.
 * See ../../README.md.
 */
/*
  This file is for Benes network related functions
*/

#ifndef BENES_H
#define BENES_H
#define apply_benes CRYPTO_NAMESPACE(apply_benes)
#define support_gen CRYPTO_NAMESPACE(support_gen)

#include "gf.h"

void apply_benes(unsigned char *, const unsigned char *, int);
void support_gen(gf *, const unsigned char *);

#endif

