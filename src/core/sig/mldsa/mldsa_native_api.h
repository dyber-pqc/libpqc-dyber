/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The mldsa-native API for all three parameter sets, as built by
 * mldsa_native_build.c: pqc_mldsa_native{44,65,87}_{keypair_internal,
 * keypair, signature_internal, signature, signature_extmu, verify_internal,
 * verify, verify_extmu, ...}. Internal to src/core/sig/mldsa; everything
 * else goes through mldsa.h.
 */

#ifndef PQC_MLDSA_NATIVE_API_H
#define PQC_MLDSA_NATIVE_API_H

#define MLD_CONFIG_FILE "core/sig/mldsa/mldsa_native_config.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "core/sig/mldsa/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include "core/sig/mldsa/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include "core/sig/mldsa/mldsa-native/mldsa_native.h"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#endif /* PQC_MLDSA_NATIVE_API_H */
