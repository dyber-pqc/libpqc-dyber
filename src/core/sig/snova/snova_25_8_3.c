/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA-25-8-3: the SNOVA Round 2 parameter set SNOVA_25_8_3 (v=25, o=8,
 * l=3, q=16; NIST security category 1), SSK variant.
 */
#define v_SNOVA 25
#define o_SNOVA 8
#define l_SNOVA 3
#define SNOVA_VTABLE_NAME    PQC_SIG_SNOVA_25_8_3
#define SNOVA_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define SNOVA_STANDARD       "SNOVA Round 2 (NIST additional signatures), SNOVA_25_8_3 SSK"
#define SNOVA_STACK_KIB 88   /* measured stack use, KiB: clang -O1 (docs/zeroization.md) */
#include "snova_level.inc"
