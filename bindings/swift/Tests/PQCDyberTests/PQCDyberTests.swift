// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Tests for the Swift binding. They need libpqc installed where the
// compiler and linker find it (e.g. /usr/local).

import Foundation
import XCTest
import Cpqc
@testable import PQCDyber

final class PQCDyberTests: XCTestCase {

    // MARK: Library

    func testInitAndVersion() {
        XCTAssertTrue(PQCDyber.initialize())
        let v = PQCDyber.version
        XCTAssertFalse(v.isEmpty)
        XCTAssertEqual(v, "\(PQCDyber.versionMajor).\(PQCDyber.versionMinor).\(PQCDyber.versionPatch)")
    }

    func testEnumeration() {
        let kems = PQCDyber.kemAlgorithms
        let sigs = PQCDyber.sigAlgorithms
        XCTAssertFalse(kems.isEmpty)
        XCTAssertFalse(sigs.isEmpty)
        XCTAssertTrue(kems.contains("ML-KEM-768"))
        XCTAssertTrue(sigs.contains("ML-DSA-65"))
        XCTAssertTrue(sigs.contains("LMS-SHA256-H10"))
    }

    // MARK: ML-KEM-768

    func testMLKEM768RoundTripAndTamper() throws {
        let kem = try KEM(algorithm: "ML-KEM-768")
        XCTAssertEqual(kem.algorithm, "ML-KEM-768")
        XCTAssertEqual(kem.publicKeySize, 1184)
        XCTAssertEqual(kem.secretKeySize, 2400)
        XCTAssertEqual(kem.ciphertextSize, 1088)
        XCTAssertEqual(kem.sharedSecretSize, 32)
        XCTAssertEqual(kem.securityLevel, 3)

        let kp = try kem.keygen()
        let enc = try kem.encaps(publicKey: kp.publicKey)
        let ss = try kem.decaps(ciphertext: enc.ciphertext, secretKey: kp.secretKey)
        XCTAssertEqual(ss, enc.sharedSecret)

        // Implicit rejection: a modified ciphertext still decapsulates,
        // to an unrelated secret.
        var bad = enc.ciphertext
        bad[bad.startIndex] ^= 0x01
        let ssBad = try kem.decaps(ciphertext: bad, secretKey: kp.secretKey)
        XCTAssertEqual(ssBad.count, 32)
        XCTAssertNotEqual(ssBad, enc.sharedSecret)
    }

    func testKEMRejectsWrongLengthKey() throws {
        let kem = try KEM(algorithm: "ML-KEM-768")
        XCTAssertThrowsError(try kem.encaps(publicKey: Data(count: 10))) { err in
            guard case PQCError.invalidLength = err else {
                return XCTFail("unexpected error \(err)")
            }
        }
    }

    // MARK: ML-DSA-65

    func testMLDSA65SignVerifyAndTamper() throws {
        let sig = try Signature(algorithm: "ML-DSA-65")
        XCTAssertFalse(sig.isStateful)
        let kp = try sig.keygen()
        XCTAssertEqual(kp.publicKey.count, 1952)
        XCTAssertEqual(kp.secretKey.count, 4032)

        let msg = Data("libpqc-dyber Swift binding test".utf8)
        let s = try sig.sign(message: msg, secretKey: kp.secretKey)
        XCTAssertLessThanOrEqual(s.count, sig.maxSignatureSize)
        XCTAssertTrue(sig.verify(message: msg, signature: s, publicKey: kp.publicKey))

        var tampered = msg
        tampered[tampered.startIndex] ^= 0x01
        XCTAssertFalse(sig.verify(message: tampered, signature: s, publicKey: kp.publicKey))

        var badSig = s
        badSig[badSig.startIndex] ^= 0x01
        XCTAssertFalse(sig.verify(message: msg, signature: badSig, publicKey: kp.publicKey))
    }

    func testMLDSA65EmptyMessage() throws {
        let sig = try Signature(algorithm: "ML-DSA-65")
        let kp = try sig.keygen()
        let s = try sig.sign(message: Data(), secretKey: kp.secretKey)
        XCTAssertTrue(sig.verify(message: Data(), signature: s, publicKey: kp.publicKey))
    }

    // MARK: LMS (stateful)

    func testLMSStatefulSigning() throws {
        let sig = try Signature(algorithm: "LMS-SHA256-H10")
        XCTAssertTrue(sig.isStateful)
        let kp = try sig.keygen()
        let msg = Data("stateful message".utf8)

        // The stateless entry point refuses a stateful scheme.
        XCTAssertThrowsError(try sig.sign(message: msg, secretKey: kp.secretKey)) { err in
            XCTAssertEqual(err as? PQCError, .operationFailed(PQC_ERROR_NOT_SUPPORTED.rawValue))
        }

        var sk = kp.secretKey
        let s1 = try sig.signStateful(message: msg, secretKey: &sk)
        XCTAssertNotEqual(sk, kp.secretKey, "secret key must advance")
        let afterFirst = sk
        let s2 = try sig.signStateful(message: msg, secretKey: &sk)
        XCTAssertNotEqual(sk, afterFirst)
        XCTAssertNotEqual(s1, s2)

        XCTAssertTrue(sig.verify(message: msg, signature: s1, publicKey: kp.publicKey))
        XCTAssertTrue(sig.verify(message: msg, signature: s2, publicKey: kp.publicKey))
        XCTAssertFalse(sig.verify(message: Data("other".utf8), signature: s1, publicKey: kp.publicKey))
    }

    // MARK: Errors

    func testUnknownAlgorithms() {
        XCTAssertThrowsError(try KEM(algorithm: "NOT-A-KEM")) { err in
            XCTAssertEqual(err as? PQCError, .unsupportedAlgorithm("NOT-A-KEM"))
        }
        XCTAssertThrowsError(try Signature(algorithm: "NOT-A-SIG")) { err in
            XCTAssertEqual(err as? PQCError, .unsupportedAlgorithm("NOT-A-SIG"))
        }
        XCTAssertThrowsError(try Signature(algorithm: "ML-KEM-768"))
    }
}
