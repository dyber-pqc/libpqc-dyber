// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

import 'dart:ffi';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';
import 'bindings.dart';

/// Signature keypair result.
class SigKeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;
  SigKeyPair(this.publicKey, this.secretKey);
}

/// Digital signature operations.
class Sig {
  final PqcBindings _bindings;
  final Pointer _handle;
  final String algorithm;

  /// Create a Signature context for the specified algorithm.
  ///
  /// Throws [ArgumentError] if the algorithm is not supported.
  Sig(this.algorithm) : _bindings = PqcBindings(), _handle = _createHandle(algorithm) {
    if (_handle == nullptr) {
      throw ArgumentError('Unsupported signature algorithm: $algorithm');
    }
  }

  static Pointer _createHandle(String algorithm) {
    final b = PqcBindings();
    final algPtr = algorithm.toNativeUtf8();
    final h = b.sigNew(algPtr);
    malloc.free(algPtr);
    return h;
  }

  /// Public key size in bytes.
  int get publicKeySize => _bindings.sigPublicKeySize(_handle);

  /// Secret key size in bytes.
  int get secretKeySize => _bindings.sigSecretKeySize(_handle);

  /// Maximum signature size in bytes.
  int get maxSignatureSize => _bindings.sigMaxSignatureSize(_handle);

  /// NIST security level (1-5).
  int get securityLevel => _bindings.sigSecurityLevel(_handle);

  /// Whether this is a stateful signature scheme.
  bool get isStateful => _bindings.sigIsStateful(_handle) != 0;

  /// Generate a new keypair.
  SigKeyPair keygen() {
    final pk = malloc<Uint8>(publicKeySize);
    final sk = malloc<Uint8>(secretKeySize);
    try {
      final rc = _bindings.sigKeygen(_handle, pk, sk);
      if (rc != 0) {
        throw StateError('Signature keygen failed: ${_bindings.statusString(rc)}');
      }
      return SigKeyPair(
        Uint8List.fromList(pk.asTypedList(publicKeySize)),
        Uint8List.fromList(sk.asTypedList(secretKeySize)),
      );
    } finally {
      malloc.free(pk);
      malloc.free(sk);
    }
  }

  /// Sign a message (stateless schemes).
  ///
  /// Stateful schemes (LMS, XMSS) must use [signStateful]; calling this on
  /// one throws a [StateError] ("not supported").
  Uint8List sign(Uint8List message, Uint8List secretKey) =>
      _sign(message, secretKey, stateful: false);

  /// Sign a message with a stateful scheme (LMS, XMSS).
  ///
  /// The library advances the one-time-key index inside the secret key, so
  /// [secretKey] is updated IN PLACE. Persist the updated key before using
  /// the signature; reusing an old copy of the key reuses one-time keys.
  Uint8List signStateful(Uint8List message, Uint8List secretKey) =>
      _sign(message, secretKey, stateful: true);

  Uint8List _sign(Uint8List message, Uint8List secretKey,
      {required bool stateful}) {
    if (secretKey.length != secretKeySize) {
      throw ArgumentError('Secret key must be $secretKeySize bytes');
    }
    final maxLen = maxSignatureSize;
    final sigBuf = malloc<Uint8>(maxLen);
    final sigLen = malloc<Size>(1);
    sigLen.value = maxLen;
    final msgPtr = _copyIn(message);
    final skPtr = _copyIn(secretKey);
    try {
      final rc = stateful
          ? _bindings.sigSignStateful(
              _handle, sigBuf, sigLen, msgPtr, message.length, skPtr)
          : _bindings.sigSign(
              _handle, sigBuf, sigLen, msgPtr, message.length, skPtr);
      if (stateful) {
        // Hand the advanced key back even on failure: the library may
        // have consumed an index before failing.
        secretKey.setAll(0, skPtr.asTypedList(secretKey.length));
      }
      if (rc != 0) {
        throw StateError('Signature sign failed: ${_bindings.statusString(rc)}');
      }
      return Uint8List.fromList(sigBuf.asTypedList(sigLen.value));
    } finally {
      skPtr.asTypedList(secretKey.length).fillRange(0, secretKey.length, 0);
      malloc.free(sigBuf);
      malloc.free(sigLen);
      malloc.free(msgPtr);
      malloc.free(skPtr);
    }
  }

  /// Verify a signature. Returns false for an invalid signature.
  bool verify(Uint8List message, Uint8List signature, Uint8List publicKey) {
    if (publicKey.length != publicKeySize) {
      throw ArgumentError('Public key must be $publicKeySize bytes');
    }
    final msgPtr = _copyIn(message);
    final sigPtr = _copyIn(signature);
    final pkPtr = _copyIn(publicKey);
    try {
      final rc = _bindings.sigVerify(
          _handle, msgPtr, message.length, sigPtr, signature.length, pkPtr);
      return rc == 0;
    } finally {
      malloc.free(msgPtr);
      malloc.free(sigPtr);
      malloc.free(pkPtr);
    }
  }

  /// Copies [data] into native memory. Always allocates at least one byte,
  /// because the C API rejects a NULL buffer even for an empty message.
  static Pointer<Uint8> _copyIn(Uint8List data) {
    final p = malloc<Uint8>(data.isEmpty ? 1 : data.length);
    p.asTypedList(data.length).setAll(0, data);
    return p;
  }

  /// Free the native signature context.
  void dispose() {
    _bindings.sigFree(_handle);
  }
}
