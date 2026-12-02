// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

import Foundation
import Cpqc

/// Post-Quantum Cryptography library namespace.
public enum PQCDyber {

    /// Library version string.
    public static var version: String {
        String(cString: pqc_version())
    }

    /// Library major version number.
    public static var versionMajor: Int {
        Int(pqc_version_major())
    }

    /// Library minor version number.
    public static var versionMinor: Int {
        Int(pqc_version_minor())
    }

    /// Library patch version number.
    public static var versionPatch: Int {
        Int(pqc_version_patch())
    }

    /// Initialize the library (idempotent). Returns `true` on success.
    @discardableResult
    public static func initialize() -> Bool {
        pqc_init() == PQC_OK
    }

    /// Clean up library resources.
    public static func cleanup() {
        pqc_cleanup()
    }

    /// All available KEM algorithm names.
    public static var kemAlgorithms: [String] {
        let count = Int(pqc_kem_algorithm_count())
        return (0..<count).compactMap { i in
            guard let ptr = pqc_kem_algorithm_name(Int32(i)) else { return nil }
            return String(cString: ptr)
        }
    }

    /// All available signature algorithm names.
    public static var sigAlgorithms: [String] {
        let count = Int(pqc_sig_algorithm_count())
        return (0..<count).compactMap { i in
            guard let ptr = pqc_sig_algorithm_name(Int32(i)) else { return nil }
            return String(cString: ptr)
        }
    }
}

/// Errors from PQC operations.
public enum PQCError: Error, LocalizedError, Equatable {
    /// The name is not a built-in, enabled algorithm of the requested kind.
    case unsupportedAlgorithm(String)
    /// An input buffer has the wrong length for the algorithm.
    case invalidLength(what: String, expected: Int, actual: Int)
    /// The library returned this `pqc_status_t` code.
    case operationFailed(Int32)

    public var errorDescription: String? {
        switch self {
        case .unsupportedAlgorithm(let name):
            return "Unsupported algorithm: \(name)"
        case .invalidLength(let what, let expected, let actual):
            return "\(what) must be \(expected) bytes, got \(actual)"
        case .operationFailed(let code):
            if let ptr = pqc_status_string(pqc_status_t(rawValue: code)) {
                return String(cString: ptr)
            }
            return "PQC operation failed with code \(code)"
        }
    }
}

/// Throws `PQCError.operationFailed` unless `rc` is `PQC_OK`.
@inline(__always)
func pqcCheck(_ rc: pqc_status_t) throws {
    guard rc == PQC_OK else { throw PQCError.operationFailed(rc.rawValue) }
}

/// Throws `PQCError.invalidLength` unless `data` has `expected` bytes.
@inline(__always)
func pqcCheckLength(_ data: Data, _ expected: Int, _ what: String) throws {
    guard data.count == expected else {
        throw PQCError.invalidLength(what: what, expected: expected, actual: data.count)
    }
}

/// Calls `body` with a pointer to `data`'s bytes. An empty `Data` has no
/// base address, but the C API rejects NULL even for a zero length, so a
/// pointer to a single zero byte stands in for it.
@inline(__always)
func withBytePointer<R>(_ data: Data, _ body: (UnsafePointer<UInt8>) throws -> R) rethrows -> R {
    if data.isEmpty {
        let zero: UInt8 = 0
        return try withUnsafePointer(to: zero) { try body($0) }
    }
    return try data.withUnsafeBytes { raw in
        try body(raw.bindMemory(to: UInt8.self).baseAddress!)
    }
}

/// Mutable counterpart of `withBytePointer`; `data` must not be empty.
@inline(__always)
func withMutableBytePointer<R>(_ data: inout Data,
                               _ body: (UnsafeMutablePointer<UInt8>) throws -> R) rethrows -> R {
    precondition(!data.isEmpty)
    return try data.withUnsafeMutableBytes { raw in
        try body(raw.bindMemory(to: UInt8.self).baseAddress!)
    }
}

/// Overwrites `data` with zeros.
@inline(__always)
func wipe(_ data: inout Data) {
    data.resetBytes(in: 0..<data.count)
}
