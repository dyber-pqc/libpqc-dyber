/*
 * Vendored from the Streamlined NTRU Prime reference implementation
 * (NIST round-3 submission package ntruprime-20201007,
 * https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz,
 * Reference_Implementation/kem/sntrupNNN), by Daniel J. Bernstein,
 * Chitchanok Chuengsatiansup, Tanja Lange and Christine van Vredendaal;
 * public domain. Changes for libpqc-dyber: the variable-length arrays
 * in Encode(), Decode() and Hash_prefix() have fixed sizes (MSVC has
 * no VLAs), HashConfirm() marks its unused pk parameter, KeyGen()
 * marks whether g was invertible public for ctgrind, Decrypt() and
 * Decap() pass their masks through a value barrier, and SHA-512
 * and the RNG come from the library (crypto_hash_sha512.h,
 * randombytes.h). See ../README.md.
 */
#ifndef Decode_H
#define Decode_H

#define Decode CRYPTO_NAMESPACE(Decode)

/* Decode(R,s,M,len) */
/* assumes 0 < M[i] < 16384 */
/* produces 0 <= R[i] < M[i] */
extern void Decode(uint16 *,const unsigned char *,const uint16 *,long long);

#endif
