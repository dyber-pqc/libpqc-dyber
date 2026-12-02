/*
 * libpqc-dyber: per-parameter-set prefixes for the vendored symbols
 * that the reference does not put through PQOV_NAMESPACE().
 */
#ifndef PQC_UOV_NAMESPACE_H
#define PQC_UOV_NAMESPACE_H
#include "params.h"
#define aes128_4r_encrypt_ffs PQOV_NAMESPACE(aes128_4r_encrypt_ffs)
#define aes128_4r_keyschedule_ffs_lut PQOV_NAMESPACE(aes128_4r_keyschedule_ffs_lut)
#define aes128_encrypt_ffs PQOV_NAMESPACE(aes128_encrypt_ffs)
#define aes128_keyschedule_ffs_lut PQOV_NAMESPACE(aes128_keyschedule_ffs_lut)
#endif
