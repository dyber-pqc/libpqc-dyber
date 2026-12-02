/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Binding test: init, enumeration, ML-KEM-768 with a tampered ciphertext,
 * ML-DSA-65 with a tampered message, LMS-SHA256-H10 stateful signing and
 * the unknown-algorithm error path.
 */

package com.dyber.pqc.kotlin

import com.dyber.pqc.PQCException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class BindingTest {

    @BeforeTest
    fun setUp() {
        PqcLibrary.init()
    }

    @Test
    fun initAndVersion() {
        assertTrue(PqcLibrary.version.isNotEmpty())
    }

    @Test
    fun enumeration() {
        val kems = KEM.algorithms()
        val sigs = Signature.algorithms()
        assertContains(kems, KEM.ML_KEM_768)
        assertContains(sigs, Signature.ML_DSA_65)
        assertContains(sigs, Signature.LMS_SHA256_H10)
        assertTrue(PqcLibrary.isKemEnabled(KEM.ML_KEM_768))
        assertFalse(PqcLibrary.isSigEnabled("NOT-AN-ALGORITHM"))
    }

    @Test
    fun mlKem768RoundTripAndTamper() {
        KEM(KEM.ML_KEM_768).use { kem ->
            // FIPS 203, Table 3.
            assertEquals(1184, kem.publicKeySize)
            assertEquals(2400, kem.secretKeySize)
            assertEquals(1088, kem.ciphertextSize)
            assertEquals(32, kem.sharedSecretSize)

            val (pk, sk) = kem.keygen()
            val (ct, ss) = kem.encaps(pk)
            assertContentEquals(ss, kem.decaps(ct, sk))

            // Implicit rejection: a modified ciphertext decapsulates to a
            // different secret rather than failing.
            val bad = ct.copyOf()
            bad[0] = (bad[0].toInt() xor 1).toByte()
            val ssBad = kem.decaps(bad, sk)
            assertEquals(32, ssBad.size)
            assertFalse(ss.contentEquals(ssBad))
        }
    }

    @Test
    fun mlDsa65SignVerifyAndTamper() {
        Signature(Signature.ML_DSA_65).use { sig ->
            assertFalse(sig.isStateful)
            val (pk, sk) = sig.keygen()
            val msg = "binding test message".toByteArray()
            val s = sig.sign(msg, sk)
            assertTrue(s.size in 1..sig.maxSignatureSize)
            assertTrue(sig.verify(msg, s, pk))

            val tampered = msg.copyOf()
            tampered[0] = (tampered[0].toInt() xor 1).toByte()
            assertFalse(sig.verify(tampered, s, pk))
        }
    }

    @Test
    fun lmsStatefulSigning() {
        Signature(Signature.LMS_SHA256_H10).use { sig ->
            assertTrue(sig.isStateful)
            val (pk, sk) = sig.keygen()
            val msg = "stateful message".toByteArray()

            val e = assertFailsWith<PQCException> { sig.sign(msg, sk) }
            assertEquals(PQCException.NOT_SUPPORTED, e.statusCode)

            val sk0 = sk.copyOf()
            val s1 = sig.signStateful(msg, sk)
            assertFalse(sk0.contentEquals(sk), "secret key must advance")
            val sk1 = sk.copyOf()
            val s2 = sig.signStateful(msg, sk)
            assertFalse(sk1.contentEquals(sk), "secret key must advance")
            assertFalse(s1.contentEquals(s2))

            assertTrue(sig.verify(msg, s1, pk))
            assertTrue(sig.verify(msg, s2, pk))
            assertFalse(sig.verify("other message".toByteArray(), s1, pk))
        }
    }

    @Test
    fun unknownAlgorithm() {
        val k = assertFailsWith<PQCException> { KEM("NOT-AN-ALGORITHM") }
        assertEquals(PQCException.NOT_SUPPORTED, k.statusCode)
        val s = assertFailsWith<PQCException> { Signature("NOT-AN-ALGORITHM") }
        assertEquals(PQCException.NOT_SUPPORTED, s.statusCode)
    }
}
