/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file rand.h
 * @brief Cryptographically secure random number generation.
 *
 * Every random value the library uses (key generation, encapsulation,
 * hedged and randomised signing) comes from pqc_randombytes(). By default
 * that is the operating system's generator: BCryptGenRandom on Windows,
 * getrandom() on Linux and FreeBSD, getentropy() on macOS and OpenBSD,
 * /dev/urandom elsewhere. The library keeps no random state of its own
 * (no buffer, pool or user-space generator), so a child process created
 * with fork() never repeats its parent's output.
 */

#ifndef PQC_RAND_H
#define PQC_RAND_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Fill a buffer with cryptographically secure random bytes.
 *
 * Uses the generator installed with pqc_set_rng() if there is one, and the
 * operating system's generator otherwise. Requests of any length are
 * filled completely (the OS calls are repeated for short reads, signals
 * and per-call limits).
 *
 * @param buf Output buffer of @p len bytes; may be NULL only if @p len is 0.
 * @param len Number of bytes to generate.
 * @return ::PQC_OK on success; ::PQC_ERROR_INVALID_ARGUMENT if @p buf is
 *         NULL and @p len is not 0; ::PQC_ERROR_RNG_FAILED if the OS
 *         generator fails, or whatever the custom callback returns. On
 *         failure the contents of @p buf are unspecified and must not be
 *         used.
 * @par Thread safety
 * Thread-safe, and safe in a child process after fork(). A custom
 * callback is called concurrently if the library is used from several
 * threads.
 */
PQC_API pqc_status_t pqc_randombytes(uint8_t *buf, size_t len);

/**
 * @brief A custom random number generator (see pqc_set_rng()).
 *
 * Must fill all @p len bytes of @p buf with cryptographically secure
 * random bytes and return ::PQC_OK, or return an error status (normally
 * ::PQC_ERROR_RNG_FAILED), which the library passes on to its caller.
 * @p ctx is the pointer given to pqc_set_rng().
 */
typedef pqc_status_t (*pqc_rng_callback_t)(uint8_t *buf, size_t len, void *ctx);

/**
 * @brief Install a custom random number generator, or restore the OS one.
 *
 * Meant for deterministic known-answer tests and for platforms whose
 * generator the library does not support. Never install a deterministic
 * generator in production.
 *
 * @param callback The generator, or NULL to restore the OS generator.
 * @param ctx      Passed unchanged to every call of @p callback; ignored
 *                 when @p callback is NULL.
 * @return ::PQC_OK.
 * @par Thread safety
 * The callback and context are replaced together atomically, and calls in
 * progress finish with the old pair. The setting is process-wide: make it
 * before other threads use the library. The callback must itself be
 * thread-safe if the library is used from several threads, and it is
 * responsible for its own fork safety (a generator that buffers output
 * must reseed in a child after fork()). Do not call this function at the
 * same time as fork() on another thread.
 */
PQC_API pqc_status_t pqc_set_rng(pqc_rng_callback_t callback, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* PQC_RAND_H */
