/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Signature class.
 */

'use strict';

const { call } = require('./native');

class Signature {
    /**
     * Create a Signature instance for the given algorithm.
     * @param {string} algorithm - e.g. "ML-DSA-65"
     * @throws {PQCError} code PQC_ERROR_NOT_SUPPORTED for an unknown algorithm
     */
    constructor(algorithm) {
        if (typeof algorithm !== 'string') {
            throw new TypeError('algorithm must be a string');
        }
        const info = call('sigInfo', algorithm);
        this._algorithm = info.algorithm;
        this._info = Object.freeze(info);
    }

    /** @returns {string} The algorithm name. */
    get algorithm() { return this._algorithm; }
    /** @returns {number} Public key size in bytes. */
    get publicKeySize() { return this._info.publicKeySize; }
    /** @returns {number} Secret key size in bytes. */
    get secretKeySize() { return this._info.secretKeySize; }
    /** @returns {number} Largest signature size in bytes. */
    get maxSignatureSize() { return this._info.maxSignatureSize; }
    /** @returns {number} NIST security level (1-5). */
    get securityLevel() { return this._info.securityLevel; }
    /** @returns {boolean} True for LMS and XMSS (use signStateful). */
    get isStateful() { return this._info.isStateful; }

    /**
     * Generate a keypair.
     * @returns {{ publicKey: Buffer, secretKey: Buffer }}
     */
    keygen() {
        return call('sigKeygen', this._algorithm);
    }

    /**
     * Sign a message (stateless algorithms).
     * @param {Buffer|Uint8Array} message
     * @param {Buffer|Uint8Array} secretKey
     * @returns {Buffer} The signature.
     * @throws {PQCError} PQC_ERROR_NOT_SUPPORTED for a stateful algorithm
     */
    sign(message, secretKey) {
        return call('sigSign', this._algorithm, message, secretKey);
    }

    /**
     * Sign a message with a stateful algorithm (LMS, XMSS).
     *
     * `secretKey` is updated in place: on success it holds the advanced
     * key, which must be stored (replacing the old one) before the
     * signature is released. Signing twice from the same key state reuses
     * a one-time key and breaks the scheme's security.
     *
     * @param {Buffer|Uint8Array} message
     * @param {Buffer|Uint8Array} secretKey - modified in place
     * @returns {Buffer} The signature.
     * @throws {PQCError} PQC_ERROR_STATE_EXHAUSTED once every one-time key is used
     */
    signStateful(message, secretKey) {
        return call('sigSignStateful', this._algorithm, message, secretKey);
    }

    /**
     * Verify a signature.
     * @param {Buffer|Uint8Array} message
     * @param {Buffer|Uint8Array} signature
     * @param {Buffer|Uint8Array} publicKey
     * @returns {boolean} True if the signature is valid.
     */
    verify(message, signature, publicKey) {
        return call('sigVerify', this._algorithm, message, signature, publicKey);
    }

    /** No native state is held; kept for API compatibility. */
    free() {}
}

module.exports = { Signature };
