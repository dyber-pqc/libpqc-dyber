/*
 * libpqc-dyber: replaces the reference's aes/snova_aes.h and snova_aes.c.
 * AES_128_CTR() is the reference's portable path (oqs_aes128_load_schedule_c
 * followed by oqs_aes128_ctr_enc_sch_c with a zero 16-byte IV), with the key
 * schedule on the stack instead of the heap. The key is the public-key seed.
 */
#ifndef SNOVA_AES_H
#define SNOVA_AES_H

#include <stddef.h>
#include <stdint.h>

#include "aes_c.c"

static int AES_128_CTR(unsigned char *output, size_t outputByteLen,
                       const unsigned char *input, size_t inputByteLen)
{
    static const unsigned char iv[16] = {0};
    uint64_t skey[22];
    uint64_t sk_exp[PQC_AES128_STATESIZE];

    (void)inputByteLen; /* always 16 */
    br_aes_ct64_keysched(skey, input, 16);
    br_aes_ct64_skey_expand(sk_exp, skey, 10);
    aes_ctr(output, outputByteLen, iv, 16, sk_exp, 10);
    return (int)outputByteLen;
}

#endif
