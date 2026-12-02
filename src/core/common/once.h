/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Run a function exactly once, safely across threads.
 *
 *   PQC_DEFINE_ONCE(name, fn)   defines a once-flag and a function
 *                               `static void name(void)` that runs fn()
 *                               the first time any thread calls it; every
 *                               other caller waits until fn() has returned.
 *
 * pthread_once on POSIX, InitOnceExecuteOnce on Windows (Vista and
 * later). Used for the algorithm registries, which are filled lazily on
 * first use and were not thread-safe before: a second thread could find
 * the "initialized" flag set while the first was still registering, and
 * look an algorithm up in a half-filled table.
 */

#ifndef PQC_CORE_COMMON_ONCE_H
#define PQC_CORE_COMMON_ONCE_H

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>

#define PQC_DEFINE_ONCE(name, fn)                                          \
    static INIT_ONCE name##_flag = INIT_ONCE_STATIC_INIT;                  \
    static BOOL CALLBACK name##_tramp(PINIT_ONCE o, PVOID p, PVOID *c)     \
    {                                                                      \
        (void)o; (void)p; (void)c;                                         \
        fn();                                                              \
        return TRUE;                                                       \
    }                                                                      \
    static void name(void)                                                 \
    {                                                                      \
        InitOnceExecuteOnce(&name##_flag, name##_tramp, NULL, NULL);       \
    }

#else

#include <pthread.h>

#define PQC_DEFINE_ONCE(name, fn)                                          \
    static pthread_once_t name##_flag = PTHREAD_ONCE_INIT;                 \
    static void name(void)                                                 \
    {                                                                      \
        (void)pthread_once(&name##_flag, fn);                              \
    }

#endif

#endif /* PQC_CORE_COMMON_ONCE_H */
