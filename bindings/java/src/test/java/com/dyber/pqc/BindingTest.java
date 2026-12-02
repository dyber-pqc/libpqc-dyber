/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Checks every language binding runs in CI: init, enumeration, an ML-KEM-768
 * round trip with a tampered ciphertext, ML-DSA-65 with a tampered message,
 * LMS-SHA256-H10 stateful signing, and the unknown-algorithm error path.
 */

package com.dyber.pqc;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class BindingTest {

    @BeforeAll
    static void init() throws PQCException {
        PQC.init();
    }

    @Test
    void initAndVersion() throws PQCException {
        PQC.init(); // idempotent
        assertFalse(PQC.version().isEmpty());
        assertTrue(PQC.version().startsWith(PQC.versionMajor() + "."));
    }

    @Test
    void enumeration() {
        List<String> kems = new ArrayList<>();
        for (int i = 0; i < PQC.kemAlgorithmCount(); i++) {
            kems.add(PQC.kemAlgorithmName(i));
        }
        List<String> sigs = new ArrayList<>();
        for (int i = 0; i < PQC.sigAlgorithmCount(); i++) {
            sigs.add(PQC.sigAlgorithmName(i));
        }
        assertTrue(kems.contains(Algorithm.ML_KEM_768), kems.toString());
        assertTrue(sigs.contains(Algorithm.ML_DSA_65), sigs.toString());
        assertTrue(sigs.contains(Algorithm.LMS_SHA256_H10), sigs.toString());
        assertTrue(PQC.kemIsEnabled(Algorithm.ML_KEM_768));
        assertTrue(PQC.sigIsEnabled(Algorithm.ML_DSA_65));
        assertFalse(PQC.kemIsEnabled("NOT-AN-ALGORITHM"));
    }

    @Test
    void mlKem768RoundTripAndTamper() throws PQCException {
        try (KEM kem = new KEM(Algorithm.ML_KEM_768)) {
            // FIPS 203, Table 3 (ML-KEM-768).
            assertEquals(1184, kem.publicKeySize());
            assertEquals(2400, kem.secretKeySize());
            assertEquals(1088, kem.ciphertextSize());
            assertEquals(32, kem.sharedSecretSize());

            KEM.KeyPair kp = kem.keygen();
            KEM.EncapsResult enc = kem.encaps(kp.publicKey);
            byte[] ss = kem.decaps(enc.ciphertext, kp.secretKey);
            assertArrayEquals(enc.sharedSecret, ss);

            // Implicit rejection: decapsulation still succeeds, but yields
            // a different (pseudorandom) secret.
            byte[] bad = enc.ciphertext.clone();
            bad[0] ^= 0x01;
            byte[] ssBad = kem.decaps(bad, kp.secretKey);
            assertEquals(32, ssBad.length);
            assertFalse(Arrays.equals(enc.sharedSecret, ssBad));
        }
    }

    @Test
    void mlDsa65SignVerifyAndTamper() throws PQCException {
        try (Signature sig = new Signature(Algorithm.ML_DSA_65)) {
            assertFalse(sig.isStateful());
            Signature.KeyPair kp = sig.keygen();
            byte[] msg = "binding test message".getBytes(StandardCharsets.UTF_8);
            byte[] s = sig.sign(msg, kp.secretKey);
            assertTrue(s.length > 0 && s.length <= sig.maxSignatureSize());
            assertTrue(sig.verify(msg, s, kp.publicKey));

            byte[] tampered = msg.clone();
            tampered[0] ^= 0x01;
            assertFalse(sig.verify(tampered, s, kp.publicKey));

            byte[] badSig = s.clone();
            badSig[badSig.length / 2] ^= 0x01;
            assertFalse(sig.verify(msg, badSig, kp.publicKey));
        }
    }

    @Test
    void lmsStatefulSigning() throws PQCException {
        try (Signature sig = new Signature(Algorithm.LMS_SHA256_H10)) {
            assertTrue(sig.isStateful());
            Signature.KeyPair kp = sig.keygen();
            byte[] msg = "stateful message".getBytes(StandardCharsets.UTF_8);

            // The stateless entry point must refuse a stateful scheme.
            PQCException e = assertThrows(PQCException.class,
                () -> sig.sign(msg, kp.secretKey));
            assertEquals(PQCException.NOT_SUPPORTED, e.getStatusCode());

            byte[] sk0 = kp.secretKey.clone();
            byte[] s1 = sig.signStateful(msg, kp.secretKey);
            byte[] sk1 = kp.secretKey.clone();
            assertFalse(Arrays.equals(sk0, sk1), "secret key must advance");
            byte[] s2 = sig.signStateful(msg, kp.secretKey);
            assertFalse(Arrays.equals(sk1, kp.secretKey), "secret key must advance");
            assertFalse(Arrays.equals(s1, s2), "each signature uses a new one-time key");

            assertTrue(sig.verify(msg, s1, kp.publicKey));
            assertTrue(sig.verify(msg, s2, kp.publicKey));
            byte[] tampered = msg.clone();
            tampered[0] ^= 0x01;
            assertFalse(sig.verify(tampered, s1, kp.publicKey));
        }
    }

    @Test
    void unknownAlgorithm() {
        PQCException k = assertThrows(PQCException.class, () -> new KEM("NOT-AN-ALGORITHM"));
        assertEquals(PQCException.NOT_SUPPORTED, k.getStatusCode());
        PQCException s = assertThrows(PQCException.class, () -> new Signature("NOT-AN-ALGORITHM"));
        assertEquals(PQCException.NOT_SUPPORTED, s.getStatusCode());
    }
}
