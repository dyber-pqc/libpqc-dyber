/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Library-level functions: initialisation, version, enumeration.
 */

package com.dyber.pqc.scalaapi

import com.dyber.pqc.PQC

object PqcLibrary {
  /** Initialise the library; throws com.dyber.pqc.PQCException on failure. */
  def init(): Unit = PQC.init()

  def cleanup(): Unit = PQC.cleanup()

  /** Library version string, e.g. "0.3.2". */
  def version: String = PQC.version()

  def kemAlgorithmNames(): Seq[String] =
    (0 until PQC.kemAlgorithmCount()).map(i => PQC.kemAlgorithmName(i))

  def sigAlgorithmNames(): Seq[String] =
    (0 until PQC.sigAlgorithmCount()).map(i => PQC.sigAlgorithmName(i))

  def isKemEnabled(algorithm: String): Boolean = PQC.kemIsEnabled(algorithm)

  def isSigEnabled(algorithm: String): Boolean = PQC.sigIsEnabled(algorithm)
}
