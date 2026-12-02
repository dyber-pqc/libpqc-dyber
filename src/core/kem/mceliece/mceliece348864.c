/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic-McEliece-348864: the round-4 parameter set mceliece348864
 * (NIST security category 1), compiled from the vendored reference
 * implementation in ref/mceliece348864 as one translation unit.
 */
#define MCELIECE_PARAM          348864
#define MCELIECE_VTABLE_NAME    PQC_KEM_MCELIECE_348864
#define MCELIECE_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define MCELIECE_STACK_KIB      24   /* measured stack use, KiB (docs/zeroization.md) */
#include "mceliece_begin.inc"

#include "ref/mceliece348864/util.c"
#include "ref/mceliece348864/transpose.c"
#include "ref/mceliece348864/gf.c"
#include "ref/mceliece348864/root.c"
#include "ref/mceliece348864/synd.c"
#undef min                  /* bm.c defines its own */
#include "ref/mceliece348864/bm.c"
#undef min
#define layer benes_layer   /* benes.c and controlbits.c each have a static layer() */
#include "ref/mceliece348864/benes.c"
#undef layer
#include "ref/mceliece348864/sk_gen.c"
#include "ref/mceliece348864/pk_gen.c"
#include "ref/mceliece348864/encrypt.c"
#include "ref/mceliece348864/decrypt.c"
#include "ref/mceliece348864/operations.c"
#include "ref/mceliece348864/controlbits.c" /* last: it leaves the macros A, B and q defined */

#include "ref/mceliece348864/api.h"       /* CRYPTO_PUBLICKEYBYTES etc. */
#include "mceliece_end.inc"
