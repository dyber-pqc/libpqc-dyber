/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The mlkem-native API for all three parameter sets, as built by
 * mlkem_native_build.c: pqc_mlkem_native{512,768,1024}_{keypair,
 * keypair_derand, enc, enc_derand, dec, check_pk, check_sk}. Internal to
 * src/core/kem/mlkem; everything else goes through mlkem.h.
 */

#ifndef PQC_MLKEM_NATIVE_API_H
#define PQC_MLKEM_NATIVE_API_H

#define MLK_CONFIG_FILE "core/kem/mlkem/mlkem_native_config.h"

#define MLK_CONFIG_PARAMETER_SET 512
#include "core/kem/mlkem/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 768
#include "core/kem/mlkem/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#define MLK_CONFIG_PARAMETER_SET 1024
#include "core/kem/mlkem/mlkem-native/mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H

#endif /* PQC_MLKEM_NATIVE_API_H */
