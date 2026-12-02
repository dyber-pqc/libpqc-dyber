/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Binding test: init, enumeration, ML-KEM-768 with a tampered ciphertext,
 * ML-DSA-65 with a tampered message, LMS-SHA256-H10 stateful signing and
 * the unknown-algorithm error path.
 */

package com.dyber.pqc.scalaapi

import com.dyber.pqc.PQCException
import org.scalatest.funsuite.AnyFunSuite

import java.nio.charset.StandardCharsets.UTF_8
import scala.util.Using

class BindingTest extends AnyFunSuite {

  PqcLibrary.init()

  private def flip(a: Array[Byte], i: Int): Array[Byte] = {
    val b = a.clone()
    b(i) = (b(i) ^ 1).toByte
    b
  }

  test("init and version") {
    PqcLibrary.init()
    assert(PqcLibrary.version.nonEmpty)
  }

  test("enumeration") {
    assert(KEM.algorithms.contains(KEM.MlKem768))
    assert(Signature.algorithms.contains(Signature.MlDsa65))
    assert(Signature.algorithms.contains(Signature.LmsSha256H10))
    assert(PqcLibrary.isKemEnabled(KEM.MlKem768))
    assert(!PqcLibrary.isSigEnabled("NOT-AN-ALGORITHM"))
  }

  test("ML-KEM-768 round trip and tampered ciphertext") {
    Using.resource(new KEM(KEM.MlKem768)) { kem =>
      // FIPS 203, Table 3.
      assert(kem.publicKeySize == 1184)
      assert(kem.secretKeySize == 2400)
      assert(kem.ciphertextSize == 1088)
      assert(kem.sharedSecretSize == 32)

      val kp = kem.keygen()
      val enc = kem.encaps(kp.publicKey)
      assert(kem.decaps(enc.ciphertext, kp.secretKey).sameElements(enc.sharedSecret))

      // Implicit rejection: decapsulation succeeds with a different secret.
      val ssBad = kem.decaps(flip(enc.ciphertext, 0), kp.secretKey)
      assert(ssBad.length == 32)
      assert(!ssBad.sameElements(enc.sharedSecret))
    }
  }

  test("ML-DSA-65 sign/verify and tampered message") {
    Using.resource(new Signature(Signature.MlDsa65)) { sig =>
      assert(!sig.isStateful)
      val kp = sig.keygen()
      val msg = "binding test message".getBytes(UTF_8)
      val s = sig.sign(msg, kp.secretKey)
      assert(s.length > 0 && s.length <= sig.maxSignatureSize)
      assert(sig.verify(msg, s, kp.publicKey))
      assert(!sig.verify(flip(msg, 0), s, kp.publicKey))
    }
  }

  test("LMS-SHA256-H10 stateful signing") {
    Using.resource(new Signature(Signature.LmsSha256H10)) { sig =>
      assert(sig.isStateful)
      val kp = sig.keygen()
      val sk = kp.secretKey
      val msg = "stateful message".getBytes(UTF_8)

      val e = intercept[PQCException](sig.sign(msg, sk))
      assert(e.getStatusCode == PQCException.NOT_SUPPORTED)

      val sk0 = sk.clone()
      val s1 = sig.signStateful(msg, sk)
      assert(!sk.sameElements(sk0), "secret key must advance")
      val sk1 = sk.clone()
      val s2 = sig.signStateful(msg, sk)
      assert(!sk.sameElements(sk1), "secret key must advance")
      assert(!s1.sameElements(s2))

      assert(sig.verify(msg, s1, kp.publicKey))
      assert(sig.verify(msg, s2, kp.publicKey))
      assert(!sig.verify(flip(msg, 0), s1, kp.publicKey))
    }
  }

  test("unknown algorithm") {
    val k = intercept[PQCException](new KEM("NOT-AN-ALGORITHM"))
    assert(k.getStatusCode == PQCException.NOT_SUPPORTED)
    val s = intercept[PQCException](new Signature("NOT-AN-ALGORITHM"))
    assert(s.getStatusCode == PQCException.NOT_SUPPORTED)
  }
}
