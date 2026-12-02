/*
 * Vendored from the UOV reference implementation, NIST round 2
 * (https://github.com/pqov/pqov, tag round2, commit 49dc53c09717),
 * which is dedicated to the public domain (CC0) or, at your option,
 * licensed under Apache-2.0. Changes for libpqc-dyber: SHAKE256 and
 * the RNG come from the library (utils_hash.h, utils_randombytes.h),
 * randombytes() reports failure and key generation and signing
 * return it, the AES-128 functions are prefixed per parameter set
 * (namespace.h), and the reference's Valgrind markers for the
 * vinegar retry and pk_seed are PQC_CT_DECLASSIFY (ctgrind), and
 * gf16.h passes the bits it multiplies by through a value barrier
 * so that clang keeps them branch-free. See ../README.md.
 */
// SPDX-License-Identifier: CC0 OR Apache-2.0
/// @file ov_keypair_computation.h
/// @brief Functions for calculating pk/sk while generating keys.
///
/// Defining an internal structure of public key.
/// Functions for calculating pk/sk for key generation.
///

#ifndef _ov_KEYPAIR_COMP_H_
#define _ov_KEYPAIR_COMP_H_

#include "ov_keypair.h"

//IF_CRYPTO_CORE:define CRYPTO_NAMESPACE

#ifdef  __cplusplus
extern  "C" {
#endif

///
/// @brief Computing parts of the sk from parts of pk and sk
///
/// @param[out] Fs       - secret key
///
#define ov_pkc_calculate_F_from_Q PQOV_NAMESPACE(ov_pkc_calculate_F_from_Q)
void ov_pkc_calculate_F_from_Q( sk_t *Fs);

///
/// @brief Computing parts of the pk from the secret key
///
/// @param[out] Qs       - parts of the pk: P3
/// @param[in]  Fs       - parts of the sk: P1, S
/// @param[in]  Ts       - parts of the sk: O
///
#define ov_pkc_calculate_Q_from_F PQOV_NAMESPACE(ov_pkc_calculate_Q_from_F)
void ov_pkc_calculate_Q_from_F( cpk_t *Qs, const sk_t *Fs, const sk_t *Ts );



///
/// @brief Computing sk S and pk P2 from P1, P2, and sk O
///
/// @param[out] F2       - S of the sk
/// @param[out] P3       - P3 of the pk
/// @param[in]  P1       - P1 of the pk
/// @param[in]  P2       - P2 of the pk
/// @param[in]  sk       - O of the sk
///
#define calculate_F2_P3 PQOV_NAMESPACE(calculate_F2_P3)
void calculate_F2_P3( unsigned char *S, unsigned char *P3, const unsigned char *P1, const unsigned char *P2, const unsigned char *sk_O );

///
/// @brief Computing sk F2 from P1, P2, and sk O
///
/// @param[out] F2       - S of the sk
/// @param[in]  P1       - P1 of the pk
/// @param[in]  P2       - P2 of the pk
/// @param[in]  sk       - O of the sk
///
#define calculate_F2 PQOV_NAMESPACE(calculate_F2)
void calculate_F2( unsigned char *S, const unsigned char *P1, const unsigned char *P2, const unsigned char *sk_O );

///
/// @brief Computing P3 of the pk from P1, P2, and sk O
///
/// @param[out] P3       - P3 of the pk
/// @param[in]  P1       - P1 of the pk
/// @param[in]  P2       - P2 of the pk
/// @param[in]  sk       - O of the sk
///
#define calculate_P3 PQOV_NAMESPACE(calculate_P3)
void calculate_P3( unsigned char *P3, const unsigned char *P1, const unsigned char *P2, const unsigned char *sk_O );




#ifdef  __cplusplus
}
#endif

#endif  // _ov_KEYPAIR_COMP_H_

