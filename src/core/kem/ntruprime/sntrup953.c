/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * sntrup953: Streamlined NTRU Prime, NIST round 3 (category 4 as
 * claimed by the submission).
 */
#define SNTRUP_P              953
#define SNTRUP_VTABLE_NAME    PQC_KEM_NTRUPRIME_SNTRUP953
#define SNTRUP_SECURITY_LEVEL PQC_SECURITY_LEVEL_4
#define SNTRUP_STACK_KIB      70   /* measured stack use, KiB (docs/zeroization.md) */
#include "sntrup_level.inc"
