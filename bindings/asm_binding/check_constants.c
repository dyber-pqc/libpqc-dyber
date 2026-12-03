/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Compile-time check that include/pqc_asm.h matches the C headers.
 * Compiling this file is the test (`make check-constants`).
 */

#include "include/pqc_asm.h"

/* Capture the asm header's values before the C enums take the names. */
#define X(name) ASM_##name = name,
enum asm_values {
    X(PQC_OK)
    X(PQC_ERROR)
    X(PQC_ERROR_INVALID_ARGUMENT)
    X(PQC_ERROR_ALLOC)
    X(PQC_ERROR_NOT_SUPPORTED)
    X(PQC_ERROR_INVALID_KEY)
    X(PQC_ERROR_VERIFICATION_FAILED)
    X(PQC_ERROR_DECAPSULATION_FAILED)
    X(PQC_ERROR_RNG_FAILED)
    X(PQC_ERROR_BUFFER_TOO_SMALL)
    X(PQC_ERROR_INTERNAL)
    X(PQC_ERROR_STATE_EXHAUSTED)
    X(PQC_ALG_TYPE_KEM)
    X(PQC_ALG_TYPE_SIG)
    X(PQC_ALG_TYPE_SIG_STATEFUL)
    X(PQC_ALG_TYPE_HYBRID_KEM)
    X(PQC_ALG_TYPE_HYBRID_SIG)
};
#undef X

#undef PQC_OK
#undef PQC_ERROR
#undef PQC_ERROR_INVALID_ARGUMENT
#undef PQC_ERROR_ALLOC
#undef PQC_ERROR_NOT_SUPPORTED
#undef PQC_ERROR_INVALID_KEY
#undef PQC_ERROR_VERIFICATION_FAILED
#undef PQC_ERROR_DECAPSULATION_FAILED
#undef PQC_ERROR_RNG_FAILED
#undef PQC_ERROR_BUFFER_TOO_SMALL
#undef PQC_ERROR_INTERNAL
#undef PQC_ERROR_STATE_EXHAUSTED
#undef PQC_ALG_TYPE_KEM
#undef PQC_ALG_TYPE_SIG
#undef PQC_ALG_TYPE_SIG_STATEFUL
#undef PQC_ALG_TYPE_HYBRID_KEM
#undef PQC_ALG_TYPE_HYBRID_SIG

#include <pqc/pqc.h>

#define SAME(name) _Static_assert(ASM_##name == (int)name, #name " differs in pqc_asm.h");
SAME(PQC_OK)
SAME(PQC_ERROR)
SAME(PQC_ERROR_INVALID_ARGUMENT)
SAME(PQC_ERROR_ALLOC)
SAME(PQC_ERROR_NOT_SUPPORTED)
SAME(PQC_ERROR_INVALID_KEY)
SAME(PQC_ERROR_VERIFICATION_FAILED)
SAME(PQC_ERROR_DECAPSULATION_FAILED)
SAME(PQC_ERROR_RNG_FAILED)
SAME(PQC_ERROR_BUFFER_TOO_SMALL)
SAME(PQC_ERROR_INTERNAL)
SAME(PQC_ERROR_STATE_EXHAUSTED)
SAME(PQC_ALG_TYPE_KEM)
SAME(PQC_ALG_TYPE_SIG)
SAME(PQC_ALG_TYPE_SIG_STATEFUL)
SAME(PQC_ALG_TYPE_HYBRID_KEM)
SAME(PQC_ALG_TYPE_HYBRID_SIG)

/* An object file must declare something. */
int pqc_asm_constants_checked(void);
int pqc_asm_constants_checked(void) { return 1; }
