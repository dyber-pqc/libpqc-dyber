/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * MAYO-1: MAYO round-2 parameter set MAYO_1 (NIST security category 1).
 */
#define MAYO_LEVEL          1
#define MAYO_VARIANT        MAYO_1
#define MAYO_VTABLE_NAME    PQC_SIG_MAYO_1
#define MAYO_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define MAYO_STACK_KIB      53   /* measured stack use, KiB (docs/zeroization.md) */
#include "mayo_level.inc"
