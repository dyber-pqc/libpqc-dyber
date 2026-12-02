/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * HQC-192: HQC v5.1 parameter set HQC-3 (NIST security category 3).
 */
#define HQC_LEVEL          3
#define HQC_VTABLE_NAME    PQC_KEM_HQC_192
#define HQC_SECURITY_LEVEL PQC_SECURITY_LEVEL_3
#define HQC_STACK_KIB      131   /* measured stack use, KiB (docs/zeroization.md) */
#include "hqc_level.inc"
