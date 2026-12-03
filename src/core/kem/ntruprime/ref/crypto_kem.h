/*
 * libpqc-dyber: the eBACS crypto_kem API of the reference, with
 * parameter-set-prefixed names (namespace.h).
 */
#ifndef PQC_SNTRUP_CRYPTO_KEM_H
#define PQC_SNTRUP_CRYPTO_KEM_H

#define crypto_kem_keypair CRYPTO_NAMESPACE(crypto_kem_keypair)
#define crypto_kem_enc CRYPTO_NAMESPACE(crypto_kem_enc)
#define crypto_kem_dec CRYPTO_NAMESPACE(crypto_kem_dec)

int crypto_kem_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_enc(unsigned char *c, unsigned char *k, const unsigned char *pk);
int crypto_kem_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk);

#endif
