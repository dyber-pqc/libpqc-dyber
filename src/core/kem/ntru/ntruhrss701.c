/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU-HRSS-701: ntruhrss701 (n = 701, q = 8192; NIST security category 3).
 */
#define NTRU_SET            ntruhrss701
#define NTRU_SET_ID         4
#define NTRU_VTABLE_NAME    PQC_KEM_NTRU_HRSS_701
#define NTRU_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#include "ntru_set.inc"
