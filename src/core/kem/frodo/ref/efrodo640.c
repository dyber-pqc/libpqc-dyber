/*
 * Vendored from the FrodoKEM reference implementation, release v1.0
 * (https://github.com/microsoft/PQCrypto-LWEKE, tag v1.0, commit
 * a2f9dec8917c), eFrodoKEM, which is the NIST round 3 FrodoKEM.
 * MIT licence, Copyright (c) Microsoft Corporation (aes_c.c is
 * tiny-AES, public domain). Changes for libpqc-dyber, made by
 * vendor_frodo.py: include paths are local; SHAKE, the RNG and the
 * build configuration come from the library (fips202.h, random.h,
 * config.h); the AES state is passed to the round functions rather
 * than kept in a file-scope pointer (concurrent calls raced on it);
 * 16-bit loads and stores through casted byte pointers are done
 * byte by byte (they could be misaligned); the CDF tables are
 * static const; seed_A, which is public, is declassified for
 * ctgrind. See ../README.md.
 */
/********************************************************************************************
* FrodoKEM: Learning with Errors Key Encapsulation
*
* Abstract: functions for eFrodoKEM-640
*           Instantiates "frodo_macrify.c" with the necessary matrix arithmetic functions
*********************************************************************************************/

#include "api_efrodo640.h"
#include "frodo_macrify.h"


// Parameters for "eFrodoKEM-640"
#define PARAMS_N 640
#define PARAMS_NBAR 8
#define PARAMS_LOGQ 15
#define PARAMS_Q (1 << PARAMS_LOGQ)
#define PARAMS_EXTRACTED_BITS 2
#define PARAMS_STRIPE_STEP 8
#define PARAMS_PARALLEL 4
#define BYTES_SEED_A 16
#define BYTES_MU (PARAMS_EXTRACTED_BITS*PARAMS_NBAR*PARAMS_NBAR)/8
#define BYTES_PKHASH CRYPTO_BYTES

#if (PARAMS_NBAR % 8 != 0)
#error You have modified the cryptographic parameters. FrodoKEM assumes PARAMS_NBAR is a multiple of 8.
#endif

// Selecting SHAKE XOF function for the KEM and noise sampling
#define shake     shake128

// CDF table
static const uint16_t CDF_TABLE[13] = {4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767};
static const uint16_t CDF_TABLE_LEN = 13;

#define crypto_kem_keypair_enc        crypto_kem_keypair_enc_eFrodo640
#define crypto_kem_dec                crypto_kem_dec_eFrodo640

#include "ekem.c"
#include "noise.c"
#if defined(USE_REFERENCE)
#include "frodo_macrify_reference.c"
#else
#include "frodo_macrify.c"
#endif
