/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU-HPS-2048-677: ntruhps2048677 (n = 677, q = 2048; NIST security category 3).
 */
#define NTRU_SET            ntruhps2048677
#define NTRU_SET_ID         2
#define NTRU_VTABLE_NAME    PQC_KEM_NTRU_HPS_2048_677
#define NTRU_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#include "ntru_set.inc"
