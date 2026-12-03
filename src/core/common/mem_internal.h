/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Internal header for secure memory management.
 */

#ifndef PQC_MEM_INTERNAL_H
#define PQC_MEM_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * pqc_malloc, pqc_calloc, pqc_free, pqc_memzero and pqc_memcmp_ct are
 * public (pqc/common.h, included above). They are not redeclared here:
 * on Windows a redeclaration without PQC_API, seen before the public one,
 * makes the DLL build fail with C2375 (different linkage).
 */

/*
 * Zero `bytes` of stack below the caller's frame. Called by the KEM and
 * signature dispatchers right after an algorithm returns, to overwrite the
 * secret temporaries its stack frames held (see docs/zeroization.md). Best
 * effort: it covers what the algorithm used only if `bytes` is at least
 * that algorithm's stack depth.
 */
void pqc_stack_wipe(size_t bytes);

/*
 * The wipe the dispatchers use for algorithms whose vtable leaves
 * stack_wipe_bytes at 0. It covers every algorithm whose measured stack use
 * is below it; the others set their own size (docs/zeroization.md).
 */
#define PQC_STACK_WIPE_DEFAULT ((size_t)32 * 1024)

/* Stack wipe size for an algorithm measured at `kib` KiB (4 KiB margin). */
#define PQC_STACK_WIPE_KIB(kib) ((size_t)((kib) + 4) * 1024)

#ifdef __cplusplus
}
#endif

#endif /* PQC_MEM_INTERNAL_H */
