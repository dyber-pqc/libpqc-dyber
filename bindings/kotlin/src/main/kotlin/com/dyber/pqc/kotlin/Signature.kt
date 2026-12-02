/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Kotlin Signature wrapper, built on the Java binding (com.dyber.pqc).
 */

package com.dyber.pqc.kotlin

import com.dyber.pqc.PQCException

/**
 * Signature keypair.
 */
class SignatureKeyPair(
    val publicKey: ByteArray,
    val secretKey: ByteArray
) {
    operator fun component1(): ByteArray = publicKey
    operator fun component2(): ByteArray = secretKey
}

/**
 * Digital signature operations.
 *
 * @param algorithm Algorithm name, e.g. "ML-DSA-65"
 * @throws PQCException with status [PQCException.NOT_SUPPORTED] if the
 *   algorithm is unknown or not enabled in the native library.
 */
class Signature(val algorithm: String) : AutoCloseable {

    private val sig = com.dyber.pqc.Signature(algorithm)

    /** Public key size in bytes. */
    val publicKeySize: Int
        get() = sig.publicKeySize()

    /** Secret key size in bytes. */
    val secretKeySize: Int
        get() = sig.secretKeySize()

    /** Maximum signature size in bytes. */
    val maxSignatureSize: Int
        get() = sig.maxSignatureSize()

    /** NIST security level (1-5). */
    val securityLevel: Int
        get() = sig.securityLevel()

    /** Whether this is a stateful scheme (LMS, XMSS); sign those with [signStateful]. */
    val isStateful: Boolean
        get() = sig.isStateful()

    /** Generate a new keypair. */
    fun keygen(): SignatureKeyPair {
        val kp = sig.keygen()
        return SignatureKeyPair(kp.publicKey, kp.secretKey)
    }

    /**
     * Sign a message with a stateless scheme.
     *
     * @throws PQCException with [PQCException.NOT_SUPPORTED] for a stateful scheme.
     */
    fun sign(message: ByteArray, secretKey: ByteArray): ByteArray =
        sig.sign(message, secretKey)

    /**
     * Sign a message with a stateful scheme (LMS, XMSS).
     *
     * On success [secretKey] is advanced **in place** to the next one-time key;
     * persist it before using the signature and never reuse an old key state.
     */
    fun signStateful(message: ByteArray, secretKey: ByteArray): ByteArray =
        sig.signStateful(message, secretKey)

    /**
     * Verify a signature.
     *
     * @return true if the signature is valid, false if it is not.
     */
    fun verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean =
        sig.verify(message, signature, publicKey)

    override fun close() = sig.close()

    companion object {
        /** Well-known algorithm names. */
        const val ML_DSA_44 = "ML-DSA-44"
        const val ML_DSA_65 = "ML-DSA-65"
        const val ML_DSA_87 = "ML-DSA-87"
        const val FN_DSA_512 = "FN-DSA-512"
        const val FN_DSA_1024 = "FN-DSA-1024"
        const val LMS_SHA256_H10 = "LMS-SHA256-H10"

        /** All signature algorithms enabled in the native library. */
        fun algorithms(): List<String> = PqcLibrary.sigAlgorithmNames()
    }
}
