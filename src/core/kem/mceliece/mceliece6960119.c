/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic-McEliece-6960119: the round-4 parameter set mceliece6960119
 * (NIST security category 5), compiled from the vendored reference
 * implementation in ref/mceliece6960119 as one translation unit.
 */
#define MCELIECE_PARAM          6960119
#define MCELIECE_VTABLE_NAME    PQC_KEM_MCELIECE_6960119
#define MCELIECE_SECURITY_LEVEL PQC_SECURITY_LEVEL_5
#define MCELIECE_STACK_KIB      48   /* measured stack use, KiB (docs/zeroization.md) */
#include "mceliece_begin.inc"

#include "ref/mceliece6960119/util.c"
#include "ref/mceliece6960119/transpose.c"
#include "ref/mceliece6960119/gf.c"
#include "ref/mceliece6960119/root.c"
#include "ref/mceliece6960119/synd.c"
#undef min                  /* bm.c defines its own */
#include "ref/mceliece6960119/bm.c"
#undef min
#define layer benes_layer   /* benes.c and controlbits.c each have a static layer() */
#include "ref/mceliece6960119/benes.c"
#undef layer
#include "ref/mceliece6960119/sk_gen.c"
#include "ref/mceliece6960119/pk_gen.c"
#include "ref/mceliece6960119/encrypt.c"
#include "ref/mceliece6960119/decrypt.c"
#include "ref/mceliece6960119/operations.c"
#include "ref/mceliece6960119/controlbits.c" /* last: it leaves the macros A, B and q defined */

#include "ref/mceliece6960119/api.h"       /* CRYPTO_PUBLICKEYBYTES etc. */
#include "mceliece_end.inc"
