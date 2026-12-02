// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import Cpqc

/// Digital signature operations.
public final class Signature {

    /// Signature keypair result.
    public struct KeyPair {
        public let publicKey: Data
        public let secretKey: Data
    }

    private let handle: OpaquePointer

    /// Create a Signature context for the specified algorithm.
    /// - Parameter algorithm: Algorithm name, e.g. "ML-DSA-65".
    /// - Throws: `PQCError.unsupportedAlgorithm` if the algorithm is not available.
    public init(algorithm: String) throws {
        guard let h = pqc_sig_new(algorithm) else {
            throw PQCError.unsupportedAlgorithm(algorithm)
        }
        self.handle = h
    }

    deinit {
        pqc_sig_free(handle)
    }

    /// The algorithm name.
    public var algorithm: String {
        String(cString: pqc_sig_algorithm(handle))
    }

    /// Public key size in bytes.
    public var publicKeySize: Int {
        pqc_sig_public_key_size(handle)
    }

    /// Secret key size in bytes.
    public var secretKeySize: Int {
        pqc_sig_secret_key_size(handle)
    }

    /// Maximum signature size in bytes.
    public var maxSignatureSize: Int {
        pqc_sig_max_signature_size(handle)
    }

    /// NIST security level (1-5).
    public var securityLevel: Int {
        Int(pqc_sig_security_level(handle).rawValue)
    }

    /// Whether this is a stateful signature scheme (LMS, XMSS).
    public var isStateful: Bool {
        pqc_sig_is_stateful(handle) != 0
    }

    /// Generate a new keypair.
    /// - Throws: `PQCError.operationFailed` on failure.
    public func keygen() throws -> KeyPair {
        var pk = Data(count: publicKeySize)
        var sk = Data(count: secretKeySize)
        let rc = withMutableBytePointer(&pk) { pkPtr in
            withMutableBytePointer(&sk) { skPtr in
                pqc_sig_keygen(handle, pkPtr, skPtr)
            }
        }
        try pqcCheck(rc)
        return KeyPair(publicKey: pk, secretKey: sk)
    }

    /// Sign a message with a stateless scheme.
    ///
    /// Stateful schemes must use `signStateful(message:secretKey:)`; for them
    /// this throws `PQCError.operationFailed(PQC_ERROR_NOT_SUPPORTED)`.
    public func sign(message: Data, secretKey: Data) throws -> Data {
        try pqcCheckLength(secretKey, secretKeySize, "Secret key")
        var sigBuf = Data(count: maxSignatureSize)
        var sigLen = sigBuf.count
        let rc = withMutableBytePointer(&sigBuf) { sigPtr in
            withBytePointer(message) { msgPtr in
                withBytePointer(secretKey) { skPtr in
                    pqc_sig_sign(handle, sigPtr, &sigLen, msgPtr, message.count, skPtr)
                }
            }
        }
        try pqcCheck(rc)
        return Data(sigBuf.prefix(sigLen))
    }

    /// Sign a message with a stateful scheme (LMS, XMSS).
    ///
    /// The library advances the one-time-key index stored in the secret key,
    /// so `secretKey` is updated in place. Persist the updated key before
    /// releasing the signature: signing again with an old copy reuses a
    /// one-time key.
    public func signStateful(message: Data, secretKey: inout Data) throws -> Data {
        try pqcCheckLength(secretKey, secretKeySize, "Secret key")
        var sigBuf = Data(count: maxSignatureSize)
        var sigLen = sigBuf.count
        let rc = withMutableBytePointer(&sigBuf) { sigPtr in
            withBytePointer(message) { msgPtr in
                withMutableBytePointer(&secretKey) { skPtr in
                    pqc_sig_sign_stateful(handle, sigPtr, &sigLen, msgPtr, message.count, skPtr)
                }
            }
        }
        try pqcCheck(rc)
        return Data(sigBuf.prefix(sigLen))
    }

    /// Verify a signature.
    /// - Returns: `true` if the signature is valid, `false` otherwise.
    public func verify(message: Data, signature: Data, publicKey: Data) -> Bool {
        guard publicKey.count == publicKeySize, !signature.isEmpty else { return false }
        let rc = withBytePointer(message) { msgPtr in
            withBytePointer(signature) { sigPtr in
                withBytePointer(publicKey) { pkPtr in
                    pqc_sig_verify(handle, msgPtr, message.count,
                                   sigPtr, signature.count, pkPtr)
                }
            }
        }
        return rc == PQC_OK
    }
}
