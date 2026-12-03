/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Scala KEM (Key Encapsulation Mechanism) wrapper.
 *
 * Built on the Java binding (com.dyber.pqc), which owns the JNI layer:
 * the native library is libpqc_jni, built by bindings/java/build-jni.sh.
 * Failures from the library are thrown as com.dyber.pqc.PQCException,
 * which carries the library's status code.
 */

package com.dyber.pqc.scalaapi

/** KEM keypair result. */
final case class KEMKeyPair(publicKey: Array[Byte], secretKey: Array[Byte])

/** KEM encapsulation result. */
final case class KEMEncapsResult(ciphertext: Array[Byte], sharedSecret: Array[Byte])

/**
 * Key Encapsulation Mechanism (KEM) operations.
 *
 * @param algorithm Algorithm name, e.g. "ML-KEM-768"
 * @throws com.dyber.pqc.PQCException with status NOT_SUPPORTED if the
 *   algorithm is unknown or not enabled in the native library.
 */
class KEM(val algorithm: String) extends AutoCloseable {

  private val kem = new com.dyber.pqc.KEM(algorithm)

  /** Public key size in bytes. */
  def publicKeySize: Int = kem.publicKeySize()

  /** Secret key size in bytes. */
  def secretKeySize: Int = kem.secretKeySize()

  /** Ciphertext size in bytes. */
  def ciphertextSize: Int = kem.ciphertextSize()

  /** Shared secret size in bytes. */
  def sharedSecretSize: Int = kem.sharedSecretSize()

  /** NIST security level (1-5). */
  def securityLevel: Int = kem.securityLevel()

  /** Generate a new keypair. */
  def keygen(): KEMKeyPair = {
    val kp = kem.keygen()
    KEMKeyPair(kp.publicKey, kp.secretKey)
  }

  /** Encapsulate: generate a shared secret and its ciphertext for a public key. */
  def encaps(publicKey: Array[Byte]): KEMEncapsResult = {
    val r = kem.encaps(publicKey)
    KEMEncapsResult(r.ciphertext, r.sharedSecret)
  }

  /** Decapsulate: recover the shared secret from a ciphertext with the secret key. */
  def decaps(ciphertext: Array[Byte], secretKey: Array[Byte]): Array[Byte] =
    kem.decaps(ciphertext, secretKey)

  override def close(): Unit = kem.close()
}

object KEM {
  val MlKem512  = "ML-KEM-512"
  val MlKem768  = "ML-KEM-768"
  val MlKem1024 = "ML-KEM-1024"
  val Hqc128    = "HQC-128"
  val Hqc192    = "HQC-192"
  val Hqc256    = "HQC-256"

  /** All KEM algorithms enabled in the native library. */
  def algorithms: Seq[String] = PqcLibrary.kemAlgorithmNames()
}
