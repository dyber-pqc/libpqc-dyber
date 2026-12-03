/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file common.h
 * @brief Common types, status codes, version, library setup and secure
 *        memory helpers.
 *
 * Included by every other public header.
 *
 * @par Thread safety (whole library)
 * Unless a function's documentation says otherwise, every function may be
 * called from several threads at once. The algorithm registries are filled
 * on first use under a once-guard, and ::PQC_KEM / ::PQC_SIG contexts are
 * read-only after creation, so one context may be shared between threads.
 * The exceptions are the process-wide settings (pqc_init(),
 * pqc_cleanup(), pqc_set_experimental(), pqc_set_rng()), which should be
 * made before other threads start using the library, and stateful
 * signing (pqc_sig_sign_stateful()), where the caller must serialise use
 * of each secret key.
 */

#ifndef PQC_COMMON_H
#define PQC_COMMON_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/export.h"
#include "pqc/pqc_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Version                                                                     */
/* -------------------------------------------------------------------------- */

/**
 * @brief The library version as a string, "MAJOR.MINOR.PATCH".
 * @return A static string; never NULL. Thread-safe.
 */
PQC_API const char *pqc_version(void);

/** @brief The major version number. Thread-safe. @return MAJOR */
PQC_API int pqc_version_major(void);

/** @brief The minor version number. Thread-safe. @return MINOR */
PQC_API int pqc_version_minor(void);

/** @brief The patch version number. Thread-safe. @return PATCH */
PQC_API int pqc_version_patch(void);

/* -------------------------------------------------------------------------- */
/* Error codes                                                                 */
/* -------------------------------------------------------------------------- */

/**
 * @brief Status code returned by every fallible function.
 *
 * ::PQC_OK is zero and every error is negative, so `rc < 0` tests for
 * failure. When an operation that produces secret output fails, the
 * library wipes the output buffers before returning (see each function).
 */
typedef enum {
    PQC_OK = 0,                           /**< Success. */
    PQC_ERROR = -1,                       /**< Unspecified failure (e.g. a signing attempt limit was reached). */
    PQC_ERROR_INVALID_ARGUMENT = -2,      /**< A required pointer was NULL, or a length or value is out of range. */
    PQC_ERROR_ALLOC = -3,                 /**< Memory allocation failed. */
    PQC_ERROR_NOT_SUPPORTED = -4,         /**< The algorithm or operation is not available (not built, experimental and hidden, or not applicable to this algorithm). */
    PQC_ERROR_INVALID_KEY = -5,           /**< A key failed its validity checks (for example the FIPS 203 input checks). */
    PQC_ERROR_VERIFICATION_FAILED = -6,   /**< The signature is not valid for this message and public key. */
    PQC_ERROR_DECAPSULATION_FAILED = -7,  /**< Decapsulation failed. KEMs with implicit rejection do not return this for an invalid ciphertext. */
    PQC_ERROR_RNG_FAILED = -8,            /**< The random number generator (OS or pqc_set_rng() callback) failed. */
    PQC_ERROR_BUFFER_TOO_SMALL = -9,      /**< An output buffer is smaller than required. */
    PQC_ERROR_INTERNAL = -10,             /**< An internal consistency check failed. */
    PQC_ERROR_STATE_EXHAUSTED = -11,      /**< A stateful signature key has no one-time keys left. */
    PQC_ERROR_STATE_PERSIST_FAILED = -12, /**< A stateful-signature persist callback failed; nothing was signed and no one-time key was used. */
} pqc_status_t;

/**
 * @brief A short English description of a status code.
 * @param status Any value; unknown values are accepted.
 * @return A static string, "unknown error" for an unknown value; never
 *         NULL. Thread-safe.
 */
PQC_API const char *pqc_status_string(pqc_status_t status);

/* -------------------------------------------------------------------------- */
/* Algorithm type classification                                               */
/* -------------------------------------------------------------------------- */

/** @brief The kind of an algorithm, as reported by pqc_algorithm_info(). */
typedef enum {
    PQC_ALG_TYPE_KEM = 1,             /**< Key encapsulation mechanism (pqc/kem.h). */
    PQC_ALG_TYPE_SIG = 2,             /**< Stateless signature scheme (pqc/sig.h). */
    PQC_ALG_TYPE_SIG_STATEFUL = 3,    /**< Stateful hash-based signature (LMS, XMSS): sign with pqc_sig_sign_stateful(). */
    PQC_ALG_TYPE_HYBRID_KEM = 4,      /**< Post-quantum KEM combined with a classical key agreement (pqc/hybrid.h). */
    PQC_ALG_TYPE_HYBRID_SIG = 5,      /**< Post-quantum signature combined with a classical one (pqc/hybrid.h). */
} pqc_alg_type_t;

/* -------------------------------------------------------------------------- */
/* Security level (NIST categories)                                            */
/* -------------------------------------------------------------------------- */

/** @brief NIST post-quantum security category of a parameter set. */
typedef enum {
    PQC_SECURITY_LEVEL_1 = 1, /**< At least as hard to break as AES-128 key search. */
    PQC_SECURITY_LEVEL_2 = 2, /**< At least as hard to break as a SHA-256 collision search. */
    PQC_SECURITY_LEVEL_3 = 3, /**< At least as hard to break as AES-192 key search. */
    PQC_SECURITY_LEVEL_4 = 4, /**< At least as hard to break as a SHA-384 collision search. */
    PQC_SECURITY_LEVEL_5 = 5, /**< At least as hard to break as AES-256 key search. */
} pqc_security_level_t;

/* -------------------------------------------------------------------------- */
/* Library initialization and cleanup                                          */
/* -------------------------------------------------------------------------- */

/**
 * @brief Optional one-time setup: probes CPU features.
 *
 * Not required: every function initialises what it needs on first use.
 * Calling it more than once is harmless.
 *
 * @return ::PQC_OK.
 * @par Thread safety
 * Call before starting threads that use the library; not safe to call
 * concurrently with pqc_cleanup().
 */
PQC_API pqc_status_t pqc_init(void);

/**
 * @brief Restore process-wide settings to their defaults.
 *
 * Removes a generator installed with pqc_set_rng(), so that a callback in
 * a module about to be unloaded is never called. Algorithm registries and
 * contexts are unaffected. Does nothing unless pqc_init() was called.
 *
 * @par Thread safety
 * Call when no other thread is using the library.
 */
PQC_API void pqc_cleanup(void);

/* -------------------------------------------------------------------------- */
/* Experimental algorithms                                                     */
/* -------------------------------------------------------------------------- */

/**
 * @brief Make experimental algorithms available, or hide them again.
 *
 * Algorithms that are built but known not to work (see CHANGELOG, Known
 * issues) are hidden by default: pqc_kem_new()/pqc_sig_new() return NULL
 * for them, pqc_kem_is_enabled()/pqc_sig_is_enabled() return 0, and the
 * algorithm enumeration skips them. pqc_set_experimental(1), or the
 * environment variable PQC_ENABLE_EXPERIMENTAL=1, makes them available
 * for development and testing. Never enable this in production.
 *
 * @param enable Nonzero to show experimental algorithms, 0 to hide them.
 * @par Thread safety
 * A process-wide setting: set it before other threads use the library.
 */
PQC_API void pqc_set_experimental(int enable);

/**
 * @brief Whether experimental algorithms are currently available.
 * @return 1 if they are (pqc_set_experimental(1), or
 *         PQC_ENABLE_EXPERIMENTAL=1 in the environment), 0 otherwise.
 *         Thread-safe.
 */
PQC_API int pqc_experimental_enabled(void);

/* -------------------------------------------------------------------------- */
/* Secure memory utilities                                                     */
/* -------------------------------------------------------------------------- */

/**
 * @brief Allocate memory that pqc_free() will wipe before releasing.
 * @param size Number of bytes; 0 returns NULL.
 * @return The allocation (16-byte aligned), or NULL on failure or
 *         overflow. Release it with pqc_free() only. Thread-safe.
 */
PQC_API void *pqc_malloc(size_t size);

/**
 * @brief Zero-initialised pqc_malloc().
 * @param count Number of elements.
 * @param size  Size of each element.
 * @return The allocation, or NULL if either argument is 0, on overflow of
 *         count * size, or on failure. Release it with pqc_free() only.
 *         Thread-safe.
 */
PQC_API void *pqc_calloc(size_t count, size_t size);

/**
 * @brief Wipe and release memory from pqc_malloc() or pqc_calloc().
 * @param ptr  The allocation, or NULL (no-op). Must not come from malloc().
 * @param size Bytes to wipe: the allocated size, or 0 to use the size
 *             recorded at allocation.
 * Thread-safe.
 */
PQC_API void pqc_free(void *ptr, size_t size);

/**
 * @brief Overwrite memory with zeros in a way the compiler cannot remove.
 *
 * Uses SecureZeroMemory, memset_s or explicit_bzero where available, and a
 * call through a volatile function pointer otherwise.
 *
 * @param ptr  Memory to wipe; NULL is a no-op.
 * @param size Number of bytes.
 * Thread-safe.
 */
PQC_API void pqc_memzero(void *ptr, size_t size);

/**
 * @brief Compare two buffers in time that depends only on @p len.
 * @param a   First buffer, @p len bytes.
 * @param b   Second buffer, @p len bytes.
 * @param len Number of bytes to compare.
 * @return 0 if the buffers are equal, nonzero otherwise (not an ordering).
 *         Thread-safe.
 */
PQC_API int pqc_memcmp_ct(const void *a, const void *b, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PQC_COMMON_H */
