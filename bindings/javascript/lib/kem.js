/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * KEM (Key Encapsulation Mechanism) class.
 */

'use strict';

const { call } = require('./native');

class KEM {
    /**
     * Create a KEM instance for the given algorithm.
     * @param {string} algorithm - e.g. "ML-KEM-768"
     * @throws {PQCError} code PQC_ERROR_NOT_SUPPORTED for an unknown algorithm
     */
    constructor(algorithm) {
        if (typeof algorithm !== 'string') {
            throw new TypeError('algorithm must be a string');
        }
        const info = call('kemInfo', algorithm);
        this._algorithm = info.algorithm;
        this._info = Object.freeze(info);
    }

    /** @returns {string} The algorithm name. */
    get algorithm() { return this._algorithm; }
    /** @returns {number} Public key size in bytes. */
    get publicKeySize() { return this._info.publicKeySize; }
    /** @returns {number} Secret key size in bytes. */
    get secretKeySize() { return this._info.secretKeySize; }
    /** @returns {number} Ciphertext size in bytes. */
    get ciphertextSize() { return this._info.ciphertextSize; }
    /** @returns {number} Shared secret size in bytes. */
    get sharedSecretSize() { return this._info.sharedSecretSize; }
    /** @returns {number} NIST security level (1-5). */
    get securityLevel() { return this._info.securityLevel; }

    /**
     * Generate a keypair.
     * @returns {{ publicKey: Buffer, secretKey: Buffer }}
     */
    keygen() {
        return call('kemKeygen', this._algorithm);
    }

    /**
     * Encapsulate a shared secret to a public key.
     * @param {Buffer|Uint8Array} publicKey
     * @returns {{ ciphertext: Buffer, sharedSecret: Buffer }}
     */
    encaps(publicKey) {
        return call('kemEncaps', this._algorithm, publicKey);
    }

    /**
     * Decapsulate a shared secret from a ciphertext using a secret key.
     * @param {Buffer|Uint8Array} ciphertext
     * @param {Buffer|Uint8Array} secretKey
     * @returns {Buffer} The shared secret.
     */
    decaps(ciphertext, secretKey) {
        return call('kemDecaps', this._algorithm, ciphertext, secretKey);
    }

    /** No native state is held; kept for API compatibility. */
    free() {}
}

module.exports = { KEM };
