/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Binding tests: run with `npm test` (node:test). They load the package
 * through its root, so they also run against an installed copy:
 *   cd node_modules/@dyber/pqc && node --test test/pqc.test.js
 */

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const pqc = require('..');
const { KEM, Signature, PQCError, Status } = pqc;

function flipByte(buf, index) {
    const out = Buffer.from(buf);
    out[index] ^= 0x01;
    return out;
}

test('library initialises and reports its version', () => {
    pqc.init();
    pqc.init(); // idempotent
    assert.match(pqc.version(), /^\d+\.\d+\.\d+/);
});

test('algorithm enumeration', () => {
    const kems = pqc.kemAlgorithms();
    const sigs = pqc.sigAlgorithms();
    assert.ok(Array.isArray(kems) && kems.length > 0);
    assert.ok(Array.isArray(sigs) && sigs.length > 0);
    assert.ok(kems.includes('ML-KEM-768'));
    assert.ok(sigs.includes('ML-DSA-65'));
    assert.ok(sigs.includes('LMS-SHA256-H10'));
    assert.deepEqual(pqc.kemAlgorithmNames(), kems);
    for (const name of kems) assert.equal(new KEM(name).algorithm, name);
    for (const name of sigs) assert.equal(new Signature(name).algorithm, name);
});

test('ML-KEM-768 round trip and ciphertext tamper', () => {
    const kem = new KEM('ML-KEM-768');
    assert.equal(kem.publicKeySize, 1184);
    assert.equal(kem.secretKeySize, 2400);
    assert.equal(kem.ciphertextSize, 1088);
    assert.equal(kem.sharedSecretSize, 32);
    assert.equal(kem.securityLevel, 3);

    const { publicKey, secretKey } = kem.keygen();
    assert.equal(publicKey.length, 1184);
    assert.equal(secretKey.length, 2400);

    const { ciphertext, sharedSecret } = kem.encaps(publicKey);
    assert.equal(ciphertext.length, 1088);
    assert.equal(sharedSecret.length, 32);
    assert.deepEqual(kem.decaps(ciphertext, secretKey), sharedSecret);

    // Uint8Array inputs work too.
    assert.deepEqual(kem.decaps(new Uint8Array(ciphertext), new Uint8Array(secretKey)),
                     sharedSecret);

    // ML-KEM rejects implicitly: a modified ciphertext decapsulates
    // without error, to a different (pseudo-random) secret.
    for (const i of [0, 500, ciphertext.length - 1]) {
        const other = kem.decaps(flipByte(ciphertext, i), secretKey);
        assert.equal(other.length, 32);
        assert.notDeepEqual(other, sharedSecret);
    }

    // Two encapsulations give different secrets.
    assert.notDeepEqual(kem.encaps(publicKey).sharedSecret, sharedSecret);
});

test('KEM rejects wrong-length inputs', () => {
    const kem = new KEM('ML-KEM-768');
    const { publicKey, secretKey } = kem.keygen();
    const { ciphertext } = kem.encaps(publicKey);
    const invalid = { name: 'PQCError', code: 'PQC_ERROR_INVALID_ARGUMENT',
                      status: Status.PQC_ERROR_INVALID_ARGUMENT };
    assert.throws(() => kem.encaps(publicKey.subarray(1)), invalid);
    assert.throws(() => kem.decaps(ciphertext.subarray(1), secretKey), invalid);
    assert.throws(() => kem.decaps(ciphertext, Buffer.concat([secretKey, Buffer.alloc(1)])),
                  invalid);
    assert.throws(() => kem.encaps('not bytes'), TypeError);
    assert.throws(() => kem.encaps(new Uint16Array(592)), TypeError);
});

test('ML-DSA-65 sign/verify and tampered message', () => {
    const sig = new Signature('ML-DSA-65');
    assert.equal(sig.publicKeySize, 1952);
    assert.equal(sig.secretKeySize, 4032);
    assert.equal(sig.maxSignatureSize, 3309);
    assert.equal(sig.isStateful, false);

    const { publicKey, secretKey } = sig.keygen();
    const msg = Buffer.from('libpqc-dyber Node.js binding test');
    const s = sig.sign(msg, secretKey);
    assert.ok(s.length > 0 && s.length <= sig.maxSignatureSize);
    assert.equal(sig.verify(msg, s, publicKey), true);

    assert.equal(sig.verify(flipByte(msg, 0), s, publicKey), false);
    assert.equal(sig.verify(msg, flipByte(s, 10), publicKey), false);
    assert.equal(sig.verify(msg, Buffer.alloc(0), publicKey), false);
    assert.equal(sig.verify(msg, s, sig.keygen().publicKey), false);

    // Empty message.
    const empty = Buffer.alloc(0);
    assert.equal(sig.verify(empty, sig.sign(empty, secretKey), publicKey), true);

    // Stateless algorithms refuse the stateful entry point.
    assert.throws(() => sig.signStateful(msg, secretKey),
                  { code: 'PQC_ERROR_NOT_SUPPORTED' });
    assert.throws(() => sig.verify(msg, s, publicKey.subarray(1)),
                  { code: 'PQC_ERROR_INVALID_ARGUMENT' });
});

test('LMS-SHA256-H10 stateful signing', () => {
    const lms = new Signature('LMS-SHA256-H10');
    assert.equal(lms.isStateful, true);
    const { publicKey, secretKey } = lms.keygen();
    const msg = Buffer.from('stateful message');

    // The stateless entry point refuses, and leaves the key alone.
    const before = Buffer.from(secretKey);
    assert.throws(() => lms.sign(msg, secretKey), { code: 'PQC_ERROR_NOT_SUPPORTED' });
    assert.deepEqual(secretKey, before);

    const s1 = lms.signStateful(msg, secretKey);
    const afterFirst = Buffer.from(secretKey);
    assert.notDeepEqual(afterFirst, before, 'secret key must advance');
    const s2 = lms.signStateful(msg, secretKey);
    assert.notDeepEqual(Buffer.from(secretKey), afterFirst, 'secret key must advance again');
    assert.notDeepEqual(s1, s2);

    assert.equal(lms.verify(msg, s1, publicKey), true);
    assert.equal(lms.verify(msg, s2, publicKey), true);
    assert.equal(lms.verify(Buffer.from('other message'), s1, publicKey), false);
});

test('unknown algorithm names raise PQCError', () => {
    for (const make of [(n) => new KEM(n), (n) => new Signature(n)]) {
        for (const name of ['NOT-AN-ALGORITHM', '', 'ML-KEM-768\0x', 'x'.repeat(1000)]) {
            assert.throws(() => make(name), (e) => {
                assert.ok(e instanceof PQCError);
                assert.equal(e.code, 'PQC_ERROR_NOT_SUPPORTED');
                assert.equal(e.status, Status.PQC_ERROR_NOT_SUPPORTED);
                return true;
            });
        }
        assert.throws(() => make(42), TypeError);
    }
    // A KEM name is not a signature name and vice versa.
    assert.throws(() => new Signature('ML-KEM-768'), PQCError);
    assert.throws(() => new KEM('ML-DSA-65'), PQCError);
});

test('algorithm constants match include/pqc/algorithms.h', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    // Repository checkout, or the copy vendored into the npm package.
    const header = [
        path.join(__dirname, '..', '..', '..', 'include', 'pqc', 'algorithms.h'),
        path.join(__dirname, '..', 'libpqc', 'include', 'pqc', 'algorithms.h'),
    ].find((p) => fs.existsSync(p));
    assert.ok(header, 'algorithms.h not found');
    const want = { KEM: {}, SIG: {} };
    const text = fs.readFileSync(header, 'utf8');
    for (const m of text.matchAll(/^#define PQC_(KEM|SIG)_(\w+)\s+"([^"]+)"/gm)) {
        want[m[1]][m[2]] = m[3];
    }
    assert.deepEqual({ ...pqc.KEM_ALGORITHMS }, want.KEM);
    assert.deepEqual({ ...pqc.SIG_ALGORITHMS }, want.SIG);
    // Everything the library lists has a constant.
    const kemNames = new Set(Object.values(pqc.KEM_ALGORITHMS));
    const sigNames = new Set(Object.values(pqc.SIG_ALGORITHMS));
    for (const n of pqc.kemAlgorithms()) assert.ok(kemNames.has(n), n);
    for (const n of pqc.sigAlgorithms()) assert.ok(sigNames.has(n), n);
});
