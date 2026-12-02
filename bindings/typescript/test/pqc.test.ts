/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Type-checks code written against index.d.ts and runs it against an
 * installed @dyber/pqc. `npm test` compiles with tsc (strict) and runs the
 * result with node:test. The @ts-expect-error lines are part of the test:
 * tsc fails if the declarations stop rejecting those calls.
 */

/// <reference path="../index.d.ts" />

import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';

import {
    KEM, Signature, PQCError, Status, StatusCode, KEMKeyPair, KEMEncapsResult,
    init, version, kemAlgorithms, sigAlgorithms, KEM_ALGORITHMS, SIG_ALGORITHMS,
} from '@dyber/pqc';
import * as pqc from '@dyber/pqc';

function flip(buf: Uint8Array, i: number): Buffer {
    const out = Buffer.from(buf);
    out[i] ^= 1;
    return out;
}

// Compile-time checks only: never called.
function typeChecks(): void {
    // @ts-expect-error algorithm must be a string
    new KEM(768);
    const kem = new KEM(KEM_ALGORITHMS.ML_KEM_768);
    // @ts-expect-error a string is not a byte array
    kem.encaps('public key');
    // @ts-expect-error read-only property
    kem.publicKeySize = 1;
    const kp: KEMKeyPair = kem.keygen();
    const enc: KEMEncapsResult = kem.encaps(new Uint8Array(kp.publicKey));
    const ss: Buffer = kem.decaps(enc.ciphertext, kp.secretKey);
    const ok: boolean = new Signature('ML-DSA-65').verify(ss, ss, ss);
    // @ts-expect-error not a status name
    const bad: StatusCode = 'PQC_ERROR_NOPE';
    const nf: -4 = Status.PQC_ERROR_NOT_SUPPORTED;
    const name: 'ML-DSA-65' = SIG_ALGORITHMS.ML_DSA_65;
    void ok; void bad; void nf; void name;
}
void typeChecks;

test('init, version and enumeration', () => {
    init();
    assert.match(version(), /^\d+\.\d+\.\d+/);
    assert.ok(kemAlgorithms().includes(KEM_ALGORITHMS.ML_KEM_768));
    assert.ok(sigAlgorithms().includes(SIG_ALGORITHMS.ML_DSA_65));
    assert.ok(sigAlgorithms().includes(SIG_ALGORITHMS.LMS_SHA256_H10));
    assert.equal(pqc.Kem, KEM);
});

test('ML-KEM-768 round trip and ciphertext tamper', () => {
    const kem = new KEM('ML-KEM-768');
    assert.equal(kem.ciphertextSize, 1088);
    const { publicKey, secretKey } = kem.keygen();
    const { ciphertext, sharedSecret } = kem.encaps(publicKey);
    assert.deepEqual(kem.decaps(ciphertext, secretKey), sharedSecret);
    assert.notDeepEqual(kem.decaps(flip(ciphertext, 7), secretKey), sharedSecret);
});

test('ML-DSA-65 sign/verify and tampered message', () => {
    const sig = new Signature('ML-DSA-65');
    const { publicKey, secretKey } = sig.keygen();
    const msg = Buffer.from('typed message');
    const s = sig.sign(msg, secretKey);
    assert.equal(sig.verify(msg, s, publicKey), true);
    assert.equal(sig.verify(flip(msg, 0), s, publicKey), false);
});

test('LMS-SHA256-H10 stateful signing', () => {
    const lms = new Signature('LMS-SHA256-H10');
    assert.equal(lms.isStateful, true);
    const { publicKey, secretKey } = lms.keygen();
    const before = Buffer.from(secretKey);
    const msg = Buffer.from('stateful');
    const s1 = lms.signStateful(msg, secretKey);
    assert.notDeepEqual(secretKey, before);
    const s2 = lms.signStateful(msg, secretKey);
    assert.equal(lms.verify(msg, s1, publicKey), true);
    assert.equal(lms.verify(msg, s2, publicKey), true);
});

test('unknown algorithm raises PQCError', () => {
    assert.throws(() => new KEM('NOT-AN-ALGORITHM'), (e: unknown) => {
        assert.ok(e instanceof PQCError);
        assert.equal(e.code, 'PQC_ERROR_NOT_SUPPORTED');
        assert.equal(e.status, Status.PQC_ERROR_NOT_SUPPORTED);
        return true;
    });
    assert.throws(() => new Signature('NOT-AN-ALGORITHM'), PQCError);
});

test('declared constants match the runtime', () => {
    // index.d.ts sits next to this package's package.json; the compiled
    // test runs from dist-test/test/.
    const dts = fs.readFileSync(path.join(__dirname, '..', '..', 'index.d.ts'), 'utf8');
    const declared = (block: string): Record<string, string> => {
        const start = dts.indexOf(`export const ${block}: {`);
        assert.ok(start >= 0, block);
        const body = dts.slice(start, dts.indexOf('};', start));
        const out: Record<string, string> = {};
        for (const m of body.matchAll(/readonly (\w+): '([^']+)'/g)) out[m[1]] = m[2];
        return out;
    };
    assert.deepEqual(declared('KEM_ALGORITHMS'), { ...KEM_ALGORITHMS });
    assert.deepEqual(declared('SIG_ALGORITHMS'), { ...SIG_ALGORITHMS });
    const status: Record<string, number> = {};
    const sbody = dts.slice(dts.indexOf('export const Status: {'));
    for (const m of sbody.slice(0, sbody.indexOf('};')).matchAll(/readonly (\w+): (-?\d+)/g)) {
        status[m[1]] = Number(m[2]);
    }
    assert.deepEqual(status, { ...Status });
    // Every runtime export is declared.
    for (const key of Object.keys(pqc).filter((k) => k !== 'default')) {
        assert.ok(new RegExp(`export (const|function|class) ${key}\\b`).test(dts), key);
    }
});
