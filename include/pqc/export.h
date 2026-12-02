/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file export.h
 * @brief Symbol export control (::PQC_API).
 */

#ifndef PQC_EXPORT_H
#define PQC_EXPORT_H

/**
 * @def PQC_API
 * @brief Marks a function as part of the public API.
 *
 * The shared library is compiled with hidden visibility, so only functions
 * declared with PQC_API are exported: `visibility("default")` with GCC and
 * Clang, `__declspec(dllexport)` when building the Windows DLL
 * (PQC_DLL_EXPORT) and `__declspec(dllimport)` when using it
 * (PQC_SHARED). Applications define PQC_SHARED when they link the
 * Windows DLL; nothing is needed elsewhere.
 */
#if defined(_WIN32) || defined(__CYGWIN__)
    #if defined(PQC_DLL_EXPORT)
        #define PQC_API __declspec(dllexport)
    #elif defined(PQC_SHARED)
        #define PQC_API __declspec(dllimport)
    #else
        #define PQC_API
    #endif
#elif defined(__GNUC__) && __GNUC__ >= 4
    #define PQC_API __attribute__((visibility("default")))
#else
    #define PQC_API
#endif

#endif /* PQC_EXPORT_H */
