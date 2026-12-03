/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Main entry point for @dyber/pqc Node.js bindings.
 */

'use strict';

const { call } = require('./native');
const { KEM } = require('./kem');
const { Signature } = require('./sig');
const { PQCError, Status } = require('./errors');
const { KEM_ALGORITHMS, SIG_ALGORITHMS } = require('./algorithms');

/** Initialise libpqc. Loading the module already does this; calling it again is harmless. */
function init() {
    call('init');
}

/** Kept for symmetry with the C API; the addon holds nothing to release. */
function cleanup() {}

/** @returns {string} The libpqc version, e.g. "0.3.2". */
function version() {
    return call('version');
}

/** @returns {string[]} Names of the enabled KEM algorithms. */
function kemAlgorithms() {
    return call('kemAlgorithms');
}

/** @returns {string[]} Names of the enabled signature algorithms. */
function sigAlgorithms() {
    return call('sigAlgorithms');
}

module.exports = {
    init,
    cleanup,
    version,
    kemAlgorithms,
    sigAlgorithms,
    kemAlgorithmNames: kemAlgorithms,
    sigAlgorithmNames: sigAlgorithms,
    KEM,
    Kem: KEM,
    Signature,
    PQCError,
    Status,
    KEM_ALGORITHMS,
    SIG_ALGORITHMS,
};
