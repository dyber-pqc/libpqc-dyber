/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * mldsa-native (mldsa-native/, v2.1.0, unmodified) for ML-DSA-44, -65 and
 * -87 in one compilation unit, as in mldsa-native's
 * examples/monolithic_build_multilevel: the level-independent code is
 * compiled with the first level only, and each level's code gets its own
 * symbol prefix. The configuration is mldsa_native_config.h; the API it
 * exports is declared in mldsa_native_api.h and used only by mldsa.c.
 */

#define MLD_CONFIG_FILE "core/sig/mldsa/mldsa_native_config.h"

/* Level-independent code with the first level. */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
/* Undefine everything at the end of the last level. */
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa-native/mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_NO_SHARED
