/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * UOV-Vs: the UOV round-2 parameter set uov-V, classic keys,
 * (n, m) = (244, 96) over GF(256) (NIST security category 5).
 */
#define _OV256_244_96
#define UOV_VTABLE_NAME    PQC_SIG_UOV_V
#define UOV_SECURITY_LEVEL PQC_SECURITY_LEVEL_5
#include "uov_level.inc"
