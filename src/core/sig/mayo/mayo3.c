/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * MAYO-3: MAYO round-2 parameter set MAYO_3 (NIST security category 3).
 */
#define MAYO_LEVEL          3
#define MAYO_VARIANT        MAYO_3
#define MAYO_VTABLE_NAME    PQC_SIG_MAYO_3
#define MAYO_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#define MAYO_STACK_KIB      102   /* measured stack use, KiB (docs/zeroization.md) */
#include "mayo_level.inc"
