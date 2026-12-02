/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU-HPS-4096-821: ntruhps4096821 (n = 821, q = 4096; NIST security category 5).
 */
#define NTRU_SET            ntruhps4096821
#define NTRU_SET_ID         3
#define NTRU_VTABLE_NAME    PQC_KEM_NTRU_HPS_4096_821
#define NTRU_SECURITY_LEVEL PQC_SECURITY_LEVEL_5
#include "ntru_set.inc"
