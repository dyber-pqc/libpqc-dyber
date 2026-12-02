/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file pqc.h
 * @brief Master include: every public header.
 *
 * Start with kem.h (key encapsulation) and sig.h (signatures); rand.h
 * describes where randomness comes from, common.h the status codes and
 * the thread-safety rules that apply throughout. The design and its
 * limits are described in docs/threat-model.md and docs/zeroization.md.
 */

#ifndef PQC_PQC_H
#define PQC_PQC_H

#include "pqc/common.h"
#include "pqc/rand.h"
#include "pqc/algorithms.h"
#include "pqc/kem.h"
#include "pqc/sig.h"
#include "pqc/hybrid.h"
#include "pqc/encoding.h"

#endif /* PQC_PQC_H */
