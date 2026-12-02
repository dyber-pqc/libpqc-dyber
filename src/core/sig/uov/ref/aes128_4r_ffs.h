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
#ifndef AES_128_4R_H_
#define AES_128_4R_H_

#include <stdint.h>


void aes128_keyschedule_ffs_lut(uint32_t *rkeys_ffs, const unsigned char *key);  // rkeys_ffs[88]

void aes128_encrypt_ffs(unsigned char *ctext0, unsigned char *ctext1, const unsigned char *ptext0, const unsigned char *ptext1, const uint32_t *rkeys_ffs);



void aes128_4r_keyschedule_ffs_lut(uint32_t *rkeys_ffs, const unsigned char *key);  // rkeys_ffs[40]

void aes128_4r_encrypt_ffs(unsigned char *ctext0, unsigned char *ctext1, const unsigned char *ptext0, const unsigned char *ptext1, const uint32_t *rkeys_ffs);


#endif  // AES_128_4R_H_
