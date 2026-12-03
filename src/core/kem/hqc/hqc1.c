/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * HQC-128: HQC v5.1 parameter set HQC-1 (NIST security category 1).
 */
#define HQC_LEVEL          1
#define HQC_VTABLE_NAME    PQC_KEM_HQC_128
#define HQC_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define HQC_STACK_KIB      66   /* measured stack use, KiB (docs/zeroization.md) */
#include "hqc_level.inc"
