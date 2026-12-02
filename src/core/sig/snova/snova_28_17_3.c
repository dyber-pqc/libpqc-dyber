/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA-28-17-3: NOT a SNOVA parameter set. No SNOVA release (round 1,
 * round 2, the 2.x updates or round 3) defines (v, o, l) = (28, 17, 3);
 * round 1 had (28, 17, 2). The name is kept so that existing callers
 * still resolve it, and it runs the Round 2 reference code at these
 * dimensions, but no official known-answer tests exist for it and nobody
 * has analysed its security: the category below is a placeholder, not a
 * claim. See README.md.
 */
#define v_SNOVA 28
#define o_SNOVA 17
#define l_SNOVA 3
#define SNOVA_VTABLE_NAME    PQC_SIG_SNOVA_28_17_3
#define SNOVA_SECURITY_LEVEL PQC_SECURITY_LEVEL_1
#define SNOVA_STANDARD       "None: not a SNOVA parameter set (Round 2 reference code at v=28, o=17, l=3)"
#define SNOVA_STACK_KIB 259   /* measured stack use, KiB: clang -O1 (docs/zeroization.md) */
#include "snova_level.inc"
