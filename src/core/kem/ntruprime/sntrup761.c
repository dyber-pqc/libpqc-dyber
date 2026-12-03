/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * sntrup761: Streamlined NTRU Prime, NIST round 3 (category 2 as
 * claimed by the submission).
 */
#define SNTRUP_P              761
#define SNTRUP_VTABLE_NAME    PQC_KEM_NTRUPRIME_SNTRUP761
#define SNTRUP_SECURITY_LEVEL PQC_SECURITY_LEVEL_2
#define SNTRUP_STACK_KIB      57   /* measured stack use, KiB (docs/zeroization.md) */
#include "sntrup_level.inc"
