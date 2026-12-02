/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS-RSDP-128-fast: CROSS v2.2, RSDP, NIST security category 1,
 * speed-optimised ("SPEED", no seed or Merkle trees).
 */
#define CATEGORY_1           1
#define RSDP                 1
#define SPEED                1
#define NO_TREES             1
#define CROSS_PARAMSET       rsdp_128_fast
#define CROSS_VTABLE_NAME    PQC_SIG_CROSS_RSDP_128_FAST
#define CROSS_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define CROSS_STACK_KIB      11   /* measured stack use, KiB (docs/zeroization.md) */
#include "cross_level.inc"
