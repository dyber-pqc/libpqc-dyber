/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Cryptographically secure random number generation.
 *
 * Provides pqc_randombytes() backed by the operating system CSPRNG,
 * with support for a user-supplied callback override via pqc_set_rng().
 *
 * Fork safety. The library keeps no random state of its own: no buffer,
 * no pool, no user-space DRBG. Every call goes to the kernel (getrandom,
 * getentropy, BCryptGenRandom or /dev/urandom), so a child process
 * created by fork() can never replay bytes its parent already drew, or
 * share future output with it. tests/unit/test_rng.c checks this. A
 * custom generator installed with pqc_set_rng() is the application's
 * responsibility: if it buffers, it must handle fork() itself.
 *
 * The callback and its context are read together without a lock (a
 * sequence counter, see below), so a thread that is inside
 * pqc_randombytes() when another thread calls fork() cannot leave the
 * child holding a lock it will never release.
 */

/*
 * The build defines _POSIX_C_SOURCE (cmake/CompilerFlags.cmake), which on
 * the BSDs hides getrandom() and getentropy(). This file needs them.
 */
#if defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
    defined(__DragonFly__)
#   undef _POSIX_C_SOURCE
#endif

#include "pqc/common.h"
#include "pqc/rand.h"
#include "core/common/rand_internal.h"

#include <limits.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Platform selection                                                         */
/* -------------------------------------------------------------------------- */
/*
 *   Windows            BCryptGenRandom (system-preferred RNG)
 *   Linux, Android     getrandom(2); /dev/urandom only if the kernel lacks
 *                      getrandom (ENOSYS, Linux < 3.17)
 *   FreeBSD >= 12      getrandom(2)
 *   macOS, OpenBSD     getentropy(2), at most 256 bytes per call
 *   anything else      /dev/urandom
 *
 * arc4random_buf() is deliberately not used: it is a user-space generator
 * whose fork behaviour depends on the C library version.
 */

#if defined(_WIN32)
#   define PQC_RNG_WINDOWS 1
#   ifndef WIN32_LEAN_AND_MEAN
#       define WIN32_LEAN_AND_MEAN
#   endif
#   include <windows.h>
#   include <bcrypt.h>
    /* Link note: requires bcrypt.lib on MSVC */
#   ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#       define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#   endif
#else
#   include <errno.h>
#   include <fcntl.h>
#   include <unistd.h>
#   include <sys/types.h>
#   include <sys/stat.h>
#   if defined(__linux__)
        /* getrandom() is in glibc >= 2.25, musl >= 1.1.20, bionic API 28. */
#       if defined(__ANDROID__) && defined(__ANDROID_API__) && __ANDROID_API__ < 28
            /* fall through to the raw system call below */
#       elif defined(__has_include)
#           if __has_include(<sys/random.h>)
#               include <sys/random.h>
#               define PQC_RNG_GETRANDOM 1
#           endif
#       elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#           if __GLIBC_PREREQ(2, 25)
#               include <sys/random.h>
#               define PQC_RNG_GETRANDOM 1
#           endif
#       endif
#       if !defined(PQC_RNG_GETRANDOM)
#           include <sys/syscall.h>
#           if defined(SYS_getrandom)
#               define PQC_RNG_GETRANDOM_SYSCALL 1
#           endif
#       endif
#   elif defined(__FreeBSD__)
#       include <sys/param.h>
#       if defined(__FreeBSD_version) && __FreeBSD_version >= 1200000
#           include <sys/random.h>
#           define PQC_RNG_GETRANDOM 1
#       endif
#   elif defined(__APPLE__)
#       include <sys/random.h>      /* getentropy, macOS 10.12+ */
#       define PQC_RNG_GETENTROPY 1
#   elif defined(__OpenBSD__)
#       define PQC_RNG_GETENTROPY 1 /* in <unistd.h> */
#   endif
#endif

/* -------------------------------------------------------------------------- */
/* Custom RNG state                                                           */
/* -------------------------------------------------------------------------- */
/*
 * The callback and its context must be read as a consistent pair. With
 * GCC or Clang this is a sequence lock: pqc_set_rng() makes the counter
 * odd, stores both pointers and makes it even again; readers retry until
 * they see the same even value before and after reading the pair. Readers
 * never write shared state, so they cannot block each other or leave a
 * lock held across fork(). Writers serialise on a spin flag; calling
 * pqc_set_rng() at the same moment as fork() on another thread is not
 * supported.
 *
 * MSVC has no fork(), and a short spin lock is enough there.
 */

static pqc_rng_callback_t s_custom_rng_cb  = NULL;
static void              *s_custom_rng_ctx = NULL;

#if defined(__GNUC__) || defined(__clang__)

static unsigned int s_rng_seq = 0;
static int          s_rng_writer = 0;

static void
rng_store(pqc_rng_callback_t cb, void *ctx)
{
    unsigned int seq;

    while (__atomic_exchange_n(&s_rng_writer, 1, __ATOMIC_ACQUIRE)) {
        /* spin: only concurrent pqc_set_rng() calls get here */
    }
    seq = __atomic_load_n(&s_rng_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&s_rng_seq, seq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&s_custom_rng_cb, cb, __ATOMIC_RELAXED);
    __atomic_store_n(&s_custom_rng_ctx, ctx, __ATOMIC_RELAXED);
    __atomic_store_n(&s_rng_seq, seq + 2u, __ATOMIC_RELEASE);
    __atomic_store_n(&s_rng_writer, 0, __ATOMIC_RELEASE);
}

static void
rng_load(pqc_rng_callback_t *cb, void **ctx)
{
    unsigned int s1, s2;

    for (;;) {
        s1 = __atomic_load_n(&s_rng_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) {
            continue;   /* a writer is mid-update */
        }
        *cb  = __atomic_load_n(&s_custom_rng_cb, __ATOMIC_RELAXED);
        *ctx = __atomic_load_n(&s_custom_rng_ctx, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        s2 = __atomic_load_n(&s_rng_seq, __ATOMIC_RELAXED);
        if (s1 == s2) {
            return;
        }
    }
}

#elif defined(_WIN32)

static volatile long s_rng_lock = 0;

static void
rng_store(pqc_rng_callback_t cb, void *ctx)
{
    while (InterlockedExchange(&s_rng_lock, 1)) { /* spin */ }
    s_custom_rng_cb  = cb;
    s_custom_rng_ctx = ctx;
    InterlockedExchange(&s_rng_lock, 0);
}

static void
rng_load(pqc_rng_callback_t *cb, void **ctx)
{
    while (InterlockedExchange(&s_rng_lock, 1)) { /* spin */ }
    *cb  = s_custom_rng_cb;
    *ctx = s_custom_rng_ctx;
    InterlockedExchange(&s_rng_lock, 0);
}

#else

/* Unknown compiler: no atomics available, single-threaded use only. */
static void
rng_store(pqc_rng_callback_t cb, void *ctx)
{
    s_custom_rng_cb  = cb;
    s_custom_rng_ctx = ctx;
}

static void
rng_load(pqc_rng_callback_t *cb, void **ctx)
{
    *cb  = s_custom_rng_cb;
    *ctx = s_custom_rng_ctx;
}

#endif

/* -------------------------------------------------------------------------- */
/* pqc_set_rng                                                                */
/* -------------------------------------------------------------------------- */

pqc_status_t
pqc_set_rng(pqc_rng_callback_t callback, void *ctx)
{
    rng_store(callback, callback != NULL ? ctx : NULL);
    return PQC_OK;
}

/* -------------------------------------------------------------------------- */
/* OS CSPRNG backends                                                         */
/* -------------------------------------------------------------------------- */

#if defined(PQC_RNG_WINDOWS)

pqc_status_t
pqc_os_randombytes(uint8_t *buf, size_t len)
{
    if (buf == NULL && len > 0) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }

    /*
     * BCryptGenRandom takes a ULONG (32 bits even on 64-bit Windows).
     * Request in chunks so that a length above 4 GiB is filled completely
     * rather than truncated to its low 32 bits.
     */
    while (len > 0) {
        ULONG chunk = len > (size_t)0x40000000u ? 0x40000000u : (ULONG)len;
        NTSTATUS status = BCryptGenRandom(NULL, (PUCHAR)buf, chunk,
                                          BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return PQC_ERROR_RNG_FAILED;
        }
        buf += chunk;
        len -= chunk;
    }
    return PQC_OK;
}

#else /* POSIX */

#if !defined(PQC_RNG_GETENTROPY)
/*
 * Read exactly len bytes from /dev/urandom. Used only where the kernel
 * offers no system call. Handles EINTR and short reads, refuses anything
 * that is not a character device, and opens the file with O_CLOEXEC so
 * the descriptor does not leak into exec'd children.
 */
static pqc_status_t
urandom_read(uint8_t *buf, size_t len)
{
    struct stat st;
    int fd;
    int flags = O_RDONLY;

#if defined(O_CLOEXEC)
    flags |= O_CLOEXEC;
#endif
    do {
        fd = open("/dev/urandom", flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return PQC_ERROR_RNG_FAILED;
    }
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        (void)close(fd);
        return PQC_ERROR_RNG_FAILED;
    }

    while (len > 0) {
        size_t want = len > (size_t)SSIZE_MAX ? (size_t)SSIZE_MAX : len;
        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return PQC_ERROR_RNG_FAILED;
        }
        if (n == 0) {           /* EOF from a random device: give up */
            (void)close(fd);
            return PQC_ERROR_RNG_FAILED;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    (void)close(fd);
    return PQC_OK;
}
#endif /* !PQC_RNG_GETENTROPY */

#if defined(PQC_RNG_GETRANDOM) || defined(PQC_RNG_GETRANDOM_SYSCALL)

static ssize_t
sys_getrandom(uint8_t *buf, size_t len)
{
#if defined(PQC_RNG_GETRANDOM)
    return getrandom(buf, len, 0);
#else
    return (ssize_t)syscall(SYS_getrandom, buf, len, 0);
#endif
}

pqc_status_t
pqc_os_randombytes(uint8_t *buf, size_t len)
{
    if (buf == NULL && len > 0) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }

    /*
     * flags = 0: block until the kernel pool is initialised, then never
     * block again. A request may be cut short by a signal (above 256
     * bytes) or capped by the kernel (32 MiB on Linux), so loop.
     */
    while (len > 0) {
        size_t want = len > (size_t)0x1000000u ? (size_t)0x1000000u : len;
        ssize_t n = sys_getrandom(buf, want);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                /* Kernel without getrandom (Linux < 3.17). */
                return urandom_read(buf, len);
            }
            return PQC_ERROR_RNG_FAILED;
        }
        if (n == 0) {
            return PQC_ERROR_RNG_FAILED;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return PQC_OK;
}

#elif defined(PQC_RNG_GETENTROPY)

pqc_status_t
pqc_os_randombytes(uint8_t *buf, size_t len)
{
    if (buf == NULL && len > 0) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }

    /* getentropy() fills at most 256 bytes per call, all or nothing. */
    while (len > 0) {
        size_t chunk = len > 256u ? 256u : len;
        if (getentropy(buf, chunk) != 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQC_ERROR_RNG_FAILED;
        }
        buf += chunk;
        len -= chunk;
    }
    return PQC_OK;
}

#else

pqc_status_t
pqc_os_randombytes(uint8_t *buf, size_t len)
{
    if (buf == NULL && len > 0) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }
    if (len == 0) {
        return PQC_OK;
    }
    return urandom_read(buf, len);
}

#endif /* POSIX backend selection */

#endif /* PQC_RNG_WINDOWS */

/* -------------------------------------------------------------------------- */
/* pqc_randombytes (public entry point)                                       */
/* -------------------------------------------------------------------------- */

pqc_status_t
pqc_randombytes(uint8_t *buf, size_t len)
{
    pqc_rng_callback_t cb;
    void *ctx;

    if (buf == NULL && len > 0) {
        return PQC_ERROR_INVALID_ARGUMENT;
    }
    if (len == 0) {
        return PQC_OK;
    }

    rng_load(&cb, &ctx);
    if (cb != NULL) {
        return cb(buf, len, ctx);
    }

    return pqc_os_randombytes(buf, len);
}
