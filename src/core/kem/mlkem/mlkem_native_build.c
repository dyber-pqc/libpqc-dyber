/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * mlkem-native (mlkem-native/, v2.1.0, unmodified) for ML-KEM-512, -768
 * and -1024 in one compilation unit, as in mlkem-native's
 * examples/monolithic_build_multilevel: the level-independent code is
 * compiled with the first level only, and each level's code gets its own
 * symbol prefix. The configuration is mlkem_native_config.h; the API it
 * exports is declared in mlkem_native_api.h and used only by mlkem.c.
 */

#define MLK_CONFIG_FILE "core/kem/mlkem/mlkem_native_config.h"

/* Level-independent code with the first level. */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
/* Undefine everything at the end of the last level. */
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem-native/mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_NO_SHARED
