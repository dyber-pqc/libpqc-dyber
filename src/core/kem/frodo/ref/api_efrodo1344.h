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
* Abstract: parameters and API for eFrodoKEM-1344
*********************************************************************************************/

#ifndef _API_eFrodo1344_H_
#define _API_eFrodo1344_H_


#define CRYPTO_SECRETKEYBYTES  43088     // sizeof(s) + CRYPTO_PUBLICKEYBYTES + 2*PARAMS_N*PARAMS_NBAR + BYTES_PKHASH
#define CRYPTO_PUBLICKEYBYTES  21520     // sizeof(seed_A) + (PARAMS_LOGQ*PARAMS_N*PARAMS_NBAR)/8
#define CRYPTO_BYTES              32
#define CRYPTO_CIPHERTEXTBYTES 21632     // (PARAMS_LOGQ*PARAMS_N*PARAMS_NBAR)/8 + (PARAMS_LOGQ*PARAMS_NBAR*PARAMS_NBAR)/8

// Algorithm name
#define CRYPTO_ALGNAME "eFrodoKEM-1344"


int crypto_kem_keypair_enc_eFrodo1344(unsigned char* ct, unsigned char* ss, unsigned char* pk, unsigned char* sk);
int crypto_kem_dec_eFrodo1344(unsigned char *ss, const unsigned char *ct, const unsigned char *sk);


#endif
