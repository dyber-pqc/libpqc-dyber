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

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Allocate memory with tracked size for later zeroization.
 * Returns NULL on failure.
 */
void *pqc_malloc(size_t size);

/*
 * Zero-initialized allocation with tracked size.
 * Returns NULL on failure or on overflow of count * size.
 */
void *pqc_calloc(size_t count, size_t size);

/*
 * Securely zeroize and then free memory.
 * If ptr is NULL this is a no-op.
 * size must match the original allocation size.
 */
void pqc_free(void *ptr, size_t size);

/*
 * Guaranteed memory zeroization that will not be optimized away.
 * Uses volatile writes and, where available, platform-specific
 * secure-zero primitives.
 */
void pqc_memzero(void *ptr, size_t size);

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

/*
 * Constant-time memory comparison (wraps ct_ops).
 * Returns 0 if the first len bytes of a and b are equal, nonzero otherwise.
 */
int pqc_memcmp_ct(const void *a, const void *b, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PQC_MEM_INTERNAL_H */
