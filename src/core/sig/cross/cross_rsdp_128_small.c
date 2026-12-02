/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS-RSDP-128-small: CROSS v2.2, RSDP, NIST security category 1,
 * signature-size-optimised ("SIG_SIZE").
 */
#define CATEGORY_1           1
#define RSDP                 1
#define SIG_SIZE             1
#define CROSS_PARAMSET       rsdp_128_small
#define CROSS_VTABLE_NAME    PQC_SIG_CROSS_RSDP_128_SMALL
#define CROSS_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define CROSS_STACK_KIB      12   /* measured stack use, KiB (docs/zeroization.md) */
#include "cross_level.inc"
