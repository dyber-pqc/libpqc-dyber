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
/* This file is for implementing the Nassimi-Sahni algorithm */
/* See David Nassimi, Sartaj Sahni "Parallel algorithms to set up the Benes permutationnetwork" */
/* See also https://cr.yp.to/papers/controlbits-20200923.pdf */

#ifndef CONTROLBITS_H
#define CONTROLBITS_H

#define controlbitsfrompermutation CRYPTO_NAMESPACE(controlbitsfrompermutation)

#include <inttypes.h>

extern void controlbitsfrompermutation(unsigned char *,const int16_t *,long long,long long,int32_t *,int16_t *);

#endif
