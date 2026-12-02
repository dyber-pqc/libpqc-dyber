/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Start of one Classic McEliece parameter set: the vendored round-4
 * reference implementation (ref/, see README.md) compiled as a single
 * translation unit, with every external symbol prefixed by parameter set
 * (ref/namespace.h, through the reference's CRYPTO_NAMESPACE hook) so
 * all five link into one library. The including file defines
 * MCELIECE_PARAM (e.g. 348864), MCELIECE_VTABLE_NAME and
 * MCELIECE_SECURITY_LEVEL, includes this file, then the reference
 * sources, then mceliece_end.inc.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "core/kem/kem_internal.h"

#include "ref/namespace.h"

/*
 * The reference builds with -Wno-unused-function -Wno-unused-parameter
 * -Wno-sign-compare (see its "build" script): its constant-time helper
 * headers define more static functions than each file uses, and it
 * compares int indices with unsigned sizes throughout. Match that here,
 * for the reference code only. Its build does not use -Wshadow, which
 * flags one loop variable in controlbits.c's cbrecursion().
 */
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#  pragma GCC diagnostic ignored "-Wunused-parameter"
#  pragma GCC diagnostic ignored "-Wsign-compare"
#  pragma GCC diagnostic ignored "-Wshadow"
#endif
