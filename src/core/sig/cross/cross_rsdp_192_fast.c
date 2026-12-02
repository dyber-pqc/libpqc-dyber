/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS-RSDP-192-fast: CROSS v2.2, RSDP, NIST security category 3,
 * speed-optimised ("SPEED", no seed or Merkle trees).
 */
#define CATEGORY_3           1
#define RSDP                 1
#define SPEED                1
#define NO_TREES             1
#define CROSS_PARAMSET       rsdp_192_fast
#define CROSS_VTABLE_NAME    PQC_SIG_CROSS_RSDP_192_FAST
#define CROSS_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#define CROSS_STACK_KIB      21   /* measured stack use, KiB (docs/zeroization.md) */
#include "cross_level.inc"
