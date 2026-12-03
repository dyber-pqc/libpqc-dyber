/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * UOV-Is: the UOV round-2 parameter set uov-Is, classic keys,
 * (n, m) = (160, 64) over GF(16) (NIST security category 1).
 */
#define _OV16_160_64
#define UOV_VTABLE_NAME    PQC_SIG_UOV_I
#define UOV_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#include "uov_level.inc"
