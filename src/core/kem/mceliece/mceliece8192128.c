/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic-McEliece-8192128: the round-4 parameter set mceliece8192128
 * (NIST security category 5), compiled from the vendored reference
 * implementation in ref/mceliece8192128 as one translation unit.
 */
#define MCELIECE_PARAM          8192128
#define MCELIECE_VTABLE_NAME    PQC_KEM_MCELIECE_8192128
#define MCELIECE_SECURITY_LEVEL PQC_SECURITY_LEVEL_5
#define MCELIECE_STACK_KIB      54   /* measured stack use, KiB (docs/zeroization.md) */
#include "mceliece_begin.inc"

#include "ref/mceliece8192128/util.c"
#include "ref/mceliece8192128/transpose.c"
#include "ref/mceliece8192128/gf.c"
#include "ref/mceliece8192128/root.c"
#include "ref/mceliece8192128/synd.c"
#undef min                  /* bm.c defines its own */
#include "ref/mceliece8192128/bm.c"
#undef min
#define layer benes_layer   /* benes.c and controlbits.c each have a static layer() */
#include "ref/mceliece8192128/benes.c"
#undef layer
#include "ref/mceliece8192128/sk_gen.c"
#include "ref/mceliece8192128/pk_gen.c"
#include "ref/mceliece8192128/encrypt.c"
#include "ref/mceliece8192128/decrypt.c"
#include "ref/mceliece8192128/operations.c"
#include "ref/mceliece8192128/controlbits.c" /* last: it leaves the macros A, B and q defined */

#include "ref/mceliece8192128/api.h"       /* CRYPTO_PUBLICKEYBYTES etc. */
#include "mceliece_end.inc"
