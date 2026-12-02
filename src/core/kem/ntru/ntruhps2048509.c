/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU-HPS-2048-509: ntruhps2048509 (n = 509, q = 2048; NIST security category 1).
 */
#define NTRU_SET            ntruhps2048509
#define NTRU_SET_ID         1
#define NTRU_VTABLE_NAME    PQC_KEM_NTRU_HPS_2048_509
#define NTRU_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#include "ntru_set.inc"
