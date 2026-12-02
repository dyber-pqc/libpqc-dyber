// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import Cpqc

/// Key Encapsulation Mechanism (KEM) operations.
public final class KEM {

    /// KEM keypair result.
    public struct KeyPair {
        public let publicKey: Data
        public let secretKey: Data
    }

    /// KEM encapsulation result.
    public struct EncapsResult {
        public let ciphertext: Data
        public let sharedSecret: Data
    }

    private let handle: OpaquePointer

    /// Create a KEM context for the specified algorithm.
    /// - Parameter algorithm: Algorithm name, e.g. "ML-KEM-768".
    /// - Throws: `PQCError.unsupportedAlgorithm` if the algorithm is not available.
    public init(algorithm: String) throws {
        guard let h = pqc_kem_new(algorithm) else {
            throw PQCError.unsupportedAlgorithm(algorithm)
        }
        self.handle = h
    }

    deinit {
        pqc_kem_free(handle)
    }

    /// The algorithm name.
    public var algorithm: String {
        String(cString: pqc_kem_algorithm(handle))
    }

    /// Public key size in bytes.
    public var publicKeySize: Int {
        pqc_kem_public_key_size(handle)
    }

    /// Secret key size in bytes.
    public var secretKeySize: Int {
        pqc_kem_secret_key_size(handle)
    }

    /// Ciphertext size in bytes.
    public var ciphertextSize: Int {
        pqc_kem_ciphertext_size(handle)
    }

    /// Shared secret size in bytes.
    public var sharedSecretSize: Int {
        pqc_kem_shared_secret_size(handle)
    }

    /// NIST security level (1-5).
    public var securityLevel: Int {
        Int(pqc_kem_security_level(handle).rawValue)
    }

    /// Generate a new keypair.
    /// - Throws: `PQCError.operationFailed` on failure.
    public func keygen() throws -> KeyPair {
        var pk = Data(count: publicKeySize)
        var sk = Data(count: secretKeySize)
        let rc = withMutableBytePointer(&pk) { pkPtr in
            withMutableBytePointer(&sk) { skPtr in
                pqc_kem_keygen(handle, pkPtr, skPtr)
            }
        }
        try pqcCheck(rc)
        return KeyPair(publicKey: pk, secretKey: sk)
    }

    /// Encapsulate: generate shared secret and ciphertext from a public key.
    /// - Throws: `PQCError.invalidLength` or `PQCError.operationFailed`.
    public func encaps(publicKey: Data) throws -> EncapsResult {
        try pqcCheckLength(publicKey, publicKeySize, "Public key")
        var ct = Data(count: ciphertextSize)
        var ss = Data(count: sharedSecretSize)
        let rc = withMutableBytePointer(&ct) { ctPtr in
            withMutableBytePointer(&ss) { ssPtr in
                withBytePointer(publicKey) { pkPtr in
                    pqc_kem_encaps(handle, ctPtr, ssPtr, pkPtr)
                }
            }
        }
        try pqcCheck(rc)
        return EncapsResult(ciphertext: ct, sharedSecret: ss)
    }

    /// Decapsulate: recover shared secret from ciphertext using secret key.
    ///
    /// For ML-KEM a modified ciphertext is not an error: decapsulation
    /// succeeds and returns an unrelated secret (implicit rejection).
    /// - Throws: `PQCError.invalidLength` or `PQCError.operationFailed`.
    public func decaps(ciphertext: Data, secretKey: Data) throws -> Data {
        try pqcCheckLength(ciphertext, ciphertextSize, "Ciphertext")
        try pqcCheckLength(secretKey, secretKeySize, "Secret key")
        var ss = Data(count: sharedSecretSize)
        let rc = withMutableBytePointer(&ss) { ssPtr in
            withBytePointer(ciphertext) { ctPtr in
                withBytePointer(secretKey) { skPtr in
                    pqc_kem_decaps(handle, ssPtr, ctPtr, skPtr)
                }
            }
        }
        try pqcCheck(rc)
        return ss
    }
}
