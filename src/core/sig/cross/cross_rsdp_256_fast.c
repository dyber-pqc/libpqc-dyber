/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS-RSDP-256-fast: CROSS v2.2, RSDP, NIST security category 5,
 * speed-optimised ("SPEED", no seed or Merkle trees).
 */
#define CATEGORY_5           1
#define RSDP                 1
#define SPEED                1
#define NO_TREES             1
#define CROSS_PARAMSET       rsdp_256_fast
#define CROSS_VTABLE_NAME    PQC_SIG_CROSS_RSDP_256_FAST
#define CROSS_SECURITY_LEVEL PQC_SECURITY_LEVEL_5
#define CROSS_STACK_KIB      33   /* measured stack use, KiB (docs/zeroization.md) */
#include "cross_level.inc"
