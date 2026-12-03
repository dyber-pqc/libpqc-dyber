/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Scala Signature wrapper, built on the Java binding (com.dyber.pqc).
 */

package com.dyber.pqc.scalaapi

/** Signature keypair result. */
final case class SignatureKeyPair(publicKey: Array[Byte], secretKey: Array[Byte])

/**
 * Digital signature operations.
 *
 * @param algorithm Algorithm name, e.g. "ML-DSA-65"
 * @throws com.dyber.pqc.PQCException with status NOT_SUPPORTED if the
 *   algorithm is unknown or not enabled in the native library.
 */
class Signature(val algorithm: String) extends AutoCloseable {

  private val sig = new com.dyber.pqc.Signature(algorithm)

  /** Public key size in bytes. */
  def publicKeySize: Int = sig.publicKeySize()

  /** Secret key size in bytes. */
  def secretKeySize: Int = sig.secretKeySize()

  /** Maximum signature size in bytes. */
  def maxSignatureSize: Int = sig.maxSignatureSize()

  /** NIST security level (1-5). */
  def securityLevel: Int = sig.securityLevel()

  /** Whether this is a stateful scheme (LMS, XMSS); sign those with [[signStateful]]. */
  def isStateful: Boolean = sig.isStateful()

  /** Generate a new keypair. */
  def keygen(): SignatureKeyPair = {
    val kp = sig.keygen()
    SignatureKeyPair(kp.publicKey, kp.secretKey)
  }

  /**
   * Sign a message with a stateless scheme.
   * Throws PQCException (NOT_SUPPORTED) for a stateful scheme.
   */
  def sign(message: Array[Byte], secretKey: Array[Byte]): Array[Byte] =
    sig.sign(message, secretKey)

  /**
   * Sign a message with a stateful scheme (LMS, XMSS).
   *
   * On success `secretKey` is advanced '''in place''' to the next one-time
   * key; persist it before using the signature and never reuse an old key state.
   */
  def signStateful(message: Array[Byte], secretKey: Array[Byte]): Array[Byte] =
    sig.signStateful(message, secretKey)

  /** Verify a signature: true if valid, false if not. */
  def verify(message: Array[Byte], signature: Array[Byte], publicKey: Array[Byte]): Boolean =
    sig.verify(message, signature, publicKey)

  override def close(): Unit = sig.close()
}

object Signature {
  val MlDsa44      = "ML-DSA-44"
  val MlDsa65      = "ML-DSA-65"
  val MlDsa87      = "ML-DSA-87"
  val FnDsa512     = "FN-DSA-512"
  val FnDsa1024    = "FN-DSA-1024"
  val LmsSha256H10 = "LMS-SHA256-H10"

  /** All signature algorithms enabled in the native library. */
  def algorithms: Seq[String] = PqcLibrary.sigAlgorithmNames()
}
