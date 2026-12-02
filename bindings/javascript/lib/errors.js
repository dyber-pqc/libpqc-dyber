/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

'use strict';

/** libpqc status values (pqc_status_t in include/pqc/common.h). */
const Status = Object.freeze({
    PQC_OK: 0,
    PQC_ERROR: -1,
    PQC_ERROR_INVALID_ARGUMENT: -2,
    PQC_ERROR_ALLOC: -3,
    PQC_ERROR_NOT_SUPPORTED: -4,
    PQC_ERROR_INVALID_KEY: -5,
    PQC_ERROR_VERIFICATION_FAILED: -6,
    PQC_ERROR_DECAPSULATION_FAILED: -7,
    PQC_ERROR_RNG_FAILED: -8,
    PQC_ERROR_BUFFER_TOO_SMALL: -9,
    PQC_ERROR_INTERNAL: -10,
    PQC_ERROR_STATE_EXHAUSTED: -11,
    PQC_ERROR_STATE_PERSIST_FAILED: -12,
});

/**
 * An error reported by libpqc. `status` is the pqc_status_t value and
 * `code` its name, e.g. -4 and "PQC_ERROR_NOT_SUPPORTED" for an unknown
 * algorithm.
 */
class PQCError extends Error {
    constructor(message, status, code) {
        super(message);
        this.name = 'PQCError';
        this.status = status;
        this.code = code;
    }
}

module.exports = { PQCError, Status };
