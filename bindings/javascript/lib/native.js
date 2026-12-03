/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Loads the compiled addon (built by cmake-js at install time) and turns
 * the errors it throws into PQCError.
 */

'use strict';

const path = require('path');
const { PQCError } = require('./errors');

function load() {
    const root = path.join(__dirname, '..', 'build');
    const tried = [];
    for (const cfg of ['Release', 'Debug']) {
        const file = path.join(root, cfg, 'pqc_addon.node');
        try {
            return require(file);
        } catch (e) {
            if (e.code !== 'MODULE_NOT_FOUND') throw e;
            tried.push(file);
        }
    }
    throw new Error('@dyber/pqc: native addon not built (looked for ' +
                    tried.join(', ') + '); run `npm rebuild @dyber/pqc`');
}

const addon = load();

/** Call an addon function, rethrowing libpqc errors as PQCError. */
function call(name, ...args) {
    try {
        return addon[name](...args);
    } catch (e) {
        if (e && typeof e.status === 'number') {
            throw new PQCError(e.message, e.status, e.code);
        }
        throw e;
    }
}

module.exports = { call };
