/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Kotlin KEM (Key Encapsulation Mechanism) wrapper.
 *
 * Built on the Java binding (com.dyber.pqc), which owns the JNI layer:
 * the native library is libpqc_jni, built by bindings/java/build-jni.sh.
 * Failures from the library are thrown as com.dyber.pqc.PQCException,
 * which carries the library's status code.
 */

package com.dyber.pqc.kotlin

import com.dyber.pqc.PQCException

/**
 * KEM keypair.
 */
class KEMKeyPair(
    val publicKey: ByteArray,
    val secretKey: ByteArray
) {
    operator fun component1(): ByteArray = publicKey
    operator fun component2(): ByteArray = secretKey
}

/**
 * KEM encapsulation result.
 */
class KEMEncapsResult(
    val ciphertext: ByteArray,
    val sharedSecret: ByteArray
) {
    operator fun component1(): ByteArray = ciphertext
    operator fun component2(): ByteArray = sharedSecret
}

/**
 * Key Encapsulation Mechanism (KEM) operations.
 *
 * @param algorithm Algorithm name, e.g. "ML-KEM-768"
 * @throws PQCException with status [PQCException.NOT_SUPPORTED] if the
 *   algorithm is unknown or not enabled in the native library.
 */
class KEM(val algorithm: String) : AutoCloseable {

    private val kem = com.dyber.pqc.KEM(algorithm)

    /** Public key size in bytes. */
    val publicKeySize: Int
        get() = kem.publicKeySize()

    /** Secret key size in bytes. */
    val secretKeySize: Int
        get() = kem.secretKeySize()

    /** Ciphertext size in bytes. */
    val ciphertextSize: Int
        get() = kem.ciphertextSize()

    /** Shared secret size in bytes. */
    val sharedSecretSize: Int
        get() = kem.sharedSecretSize()

    /** NIST security level (1-5). */
    val securityLevel: Int
        get() = kem.securityLevel()

    /** Generate a new keypair. */
    fun keygen(): KEMKeyPair {
        val kp = kem.keygen()
        return KEMKeyPair(kp.publicKey, kp.secretKey)
    }

    /** Encapsulate: generate a shared secret and its ciphertext for a public key. */
    fun encaps(publicKey: ByteArray): KEMEncapsResult {
        val r = kem.encaps(publicKey)
        return KEMEncapsResult(r.ciphertext, r.sharedSecret)
    }

    /** Decapsulate: recover the shared secret from a ciphertext with the secret key. */
    fun decaps(ciphertext: ByteArray, secretKey: ByteArray): ByteArray =
        kem.decaps(ciphertext, secretKey)

    override fun close() = kem.close()

    companion object {
        /** Well-known algorithm names. */
        const val ML_KEM_512 = "ML-KEM-512"
        const val ML_KEM_768 = "ML-KEM-768"
        const val ML_KEM_1024 = "ML-KEM-1024"
        const val HQC_128 = "HQC-128"
        const val HQC_192 = "HQC-192"
        const val HQC_256 = "HQC-256"

        /** All KEM algorithms enabled in the native library. */
        fun algorithms(): List<String> = PqcLibrary.kemAlgorithmNames()
    }
}
