/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic-McEliece-460896: the round-4 parameter set mceliece460896
 * (NIST security category 3), compiled from the vendored reference
 * implementation in ref/mceliece460896 as one translation unit.
 */
#define MCELIECE_PARAM          460896
#define MCELIECE_VTABLE_NAME    PQC_KEM_MCELIECE_460896
#define MCELIECE_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#define MCELIECE_STACK_KIB      38   /* measured stack use, KiB (docs/zeroization.md) */
#include "mceliece_begin.inc"

#include "ref/mceliece460896/util.c"
#include "ref/mceliece460896/transpose.c"
#include "ref/mceliece460896/gf.c"
#include "ref/mceliece460896/root.c"
#include "ref/mceliece460896/synd.c"
#undef min                  /* bm.c defines its own */
#include "ref/mceliece460896/bm.c"
#undef min
#define layer benes_layer   /* benes.c and controlbits.c each have a static layer() */
#include "ref/mceliece460896/benes.c"
#undef layer
#include "ref/mceliece460896/sk_gen.c"
#include "ref/mceliece460896/pk_gen.c"
#include "ref/mceliece460896/encrypt.c"
#include "ref/mceliece460896/decrypt.c"
#include "ref/mceliece460896/operations.c"
#include "ref/mceliece460896/controlbits.c" /* last: it leaves the macros A, B and q defined */

#include "ref/mceliece460896/api.h"       /* CRYPTO_PUBLICKEYBYTES etc. */
#include "mceliece_end.inc"
