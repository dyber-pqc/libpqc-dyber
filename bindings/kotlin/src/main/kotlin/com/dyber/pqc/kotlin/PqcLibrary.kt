/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Library-level functions: initialisation, version, enumeration.
 */

package com.dyber.pqc.kotlin

import com.dyber.pqc.PQC

object PqcLibrary {
    /** Initialise the library; throws com.dyber.pqc.PQCException on failure. */
    fun init() = PQC.init()

    fun cleanup() = PQC.cleanup()

    /** Library version string, e.g. "0.3.2". */
    val version: String
        get() = PQC.version()

    fun kemAlgorithmNames(): List<String> =
        (0 until PQC.kemAlgorithmCount()).map { PQC.kemAlgorithmName(it) }

    fun sigAlgorithmNames(): List<String> =
        (0 until PQC.sigAlgorithmCount()).map { PQC.sigAlgorithmName(it) }

    fun isKemEnabled(algorithm: String): Boolean = PQC.kemIsEnabled(algorithm)

    fun isSigEnabled(algorithm: String): Boolean = PQC.sigIsEnabled(algorithm)
}
