<?php
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Exception thrown for every libpqc failure.
 */

declare(strict_types=1);

namespace Dyber\PQC;

use RuntimeException;

/**
 * Thrown for an unknown or disabled algorithm, an input of the wrong
 * length, or a non-zero status from the C library. getCode() returns the
 * libpqc status (PQC::ERROR_*). A RuntimeException, so existing catch
 * clauses keep working.
 */
class PQCException extends RuntimeException
{
}
