/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA-24-5-4: the SNOVA Round 2 parameter set SNOVA_24_5_4 (v=24, o=5,
 * l=4, q=16; NIST security category 1), SSK variant.
 */
#define v_SNOVA 24
#define o_SNOVA 5
#define l_SNOVA 4
#define SNOVA_VTABLE_NAME    PQC_SIG_SNOVA_24_5_4
#define SNOVA_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define SNOVA_STANDARD       "SNOVA Round 2 (NIST additional signatures), SNOVA_24_5_4 SSK"
#define SNOVA_STACK_KIB 85   /* measured stack use, KiB (docs/zeroization.md) */
#include "snova_level.inc"
