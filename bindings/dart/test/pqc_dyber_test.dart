// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Tests for the Dart binding. They need libpqc's shared library on the
// loader path (or PQC_LIB_PATH pointing at it).

import 'dart:convert';
import 'dart:typed_data';

import 'package:pqc_dyber/pqc_dyber.dart';
import 'package:test/test.dart';

Uint8List bytes(String s) => Uint8List.fromList(utf8.encode(s));

bool sameBytes(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

void main() {
  group('library', () {
    test('initialises and reports a version', () {
      final pqc = PqcBindings();
      expect(pqc.init(), equals(0));
      expect(pqc.version(), matches(RegExp(r'^\d+\.\d+\.\d+')));
    });

    test('enumerates algorithms', () {
      final pqc = PqcBindings();
      final kems = pqc.kemAlgorithms();
      final sigs = pqc.sigAlgorithms();
      expect(kems.length, equals(pqc.kemAlgorithmCount()));
      expect(sigs.length, equals(pqc.sigAlgorithmCount()));
      expect(kems, contains('ML-KEM-768'));
      expect(sigs, contains('ML-DSA-65'));
      expect(sigs, contains('LMS-SHA256-H10'));
    });
  });

  group('ML-KEM-768', () {
    late Kem kem;
    setUp(() => kem = Kem('ML-KEM-768'));
    tearDown(() => kem.dispose());

    test('reports FIPS 203 sizes', () {
      expect(kem.publicKeySize, equals(1184));
      expect(kem.secretKeySize, equals(2400));
      expect(kem.ciphertextSize, equals(1088));
      expect(kem.sharedSecretSize, equals(32));
      expect(kem.securityLevel, equals(3));
    });

    test('round trip agrees and a modified ciphertext does not', () {
      final kp = kem.keygen();
      final enc = kem.encaps(kp.publicKey);
      final ss = kem.decaps(enc.ciphertext, kp.secretKey);
      expect(sameBytes(ss, enc.sharedSecret), isTrue);

      // Implicit rejection: decapsulation succeeds but yields an
      // unrelated secret.
      final bad = Uint8List.fromList(enc.ciphertext);
      bad[0] ^= 0x01;
      final ssBad = kem.decaps(bad, kp.secretKey);
      expect(ssBad.length, equals(32));
      expect(sameBytes(ssBad, enc.sharedSecret), isFalse);
    });

    test('rejects a wrong-length public key', () {
      expect(() => kem.encaps(Uint8List(10)), throwsArgumentError);
    });
  });

  group('ML-DSA-65', () {
    late Sig sig;
    setUp(() => sig = Sig('ML-DSA-65'));
    tearDown(() => sig.dispose());

    test('signs and verifies; a modified message is rejected', () {
      expect(sig.isStateful, isFalse);
      final kp = sig.keygen();
      expect(kp.publicKey.length, equals(1952));
      expect(kp.secretKey.length, equals(4032));
      final msg = bytes('libpqc-dyber Dart binding test');
      final s = sig.sign(msg, kp.secretKey);
      expect(s.length, lessThanOrEqualTo(sig.maxSignatureSize));
      expect(sig.verify(msg, s, kp.publicKey), isTrue);

      final tampered = Uint8List.fromList(msg);
      tampered[0] ^= 0x01;
      expect(sig.verify(tampered, s, kp.publicKey), isFalse);

      final badSig = Uint8List.fromList(s);
      badSig[0] ^= 0x01;
      expect(sig.verify(msg, badSig, kp.publicKey), isFalse);
    });

    test('signs an empty message', () {
      final kp = sig.keygen();
      final empty = Uint8List(0);
      final s = sig.sign(empty, kp.secretKey);
      expect(sig.verify(empty, s, kp.publicKey), isTrue);
    });
  });

  group('LMS-SHA256-H10 (stateful)', () {
    test('signStateful advances the key; both signatures verify', () {
      final sig = Sig('LMS-SHA256-H10');
      try {
        expect(sig.isStateful, isTrue);
        final kp = sig.keygen();
        final msg = bytes('stateful message');

        // The stateless entry point refuses stateful schemes.
        expect(() => sig.sign(msg, kp.secretKey), throwsStateError);

        final before = Uint8List.fromList(kp.secretKey);
        final s1 = sig.signStateful(msg, kp.secretKey);
        expect(sameBytes(before, kp.secretKey), isFalse,
            reason: 'secret key must be updated in place');
        final afterFirst = Uint8List.fromList(kp.secretKey);
        final s2 = sig.signStateful(msg, kp.secretKey);
        expect(sameBytes(afterFirst, kp.secretKey), isFalse);
        expect(sameBytes(s1, s2), isFalse);

        expect(sig.verify(msg, s1, kp.publicKey), isTrue);
        expect(sig.verify(msg, s2, kp.publicKey), isTrue);
        expect(sig.verify(bytes('other message'), s1, kp.publicKey), isFalse);
      } finally {
        sig.dispose();
      }
    });
  });

  group('errors', () {
    test('unknown KEM name throws ArgumentError', () {
      expect(() => Kem('NOT-A-KEM'), throwsArgumentError);
    });
    test('unknown signature name throws ArgumentError', () {
      expect(() => Sig('NOT-A-SIG'), throwsArgumentError);
    });
    test('a KEM name is not a signature name', () {
      expect(() => Sig('ML-KEM-768'), throwsArgumentError);
    });
  });
}
