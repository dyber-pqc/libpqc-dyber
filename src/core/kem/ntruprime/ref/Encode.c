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
#include "uint16.h"
#include "uint32.h"
#include "Encode.h"

/* 0 <= R[i] < M[i] < 16384 */
void Encode(unsigned char *out,const uint16 *R,const uint16 *M,long long len)
{
  if (len == 1) {
    uint16 r = R[0];
    uint16 m = M[0];
    while (m > 1) {
      *out++ = r;
      r >>= 8;
      m = (m+255)>>8;
    }
  }
  if (len > 1) {
    /* libpqc-dyber: fixed sizes instead of (len+1)/2, as len <= SNTRUP_P */
    uint16 R2[(SNTRUP_P+1)/2];
    uint16 M2[(SNTRUP_P+1)/2];
    long long i;
    for (i = 0;i < len-1;i += 2) {
      uint32 m0 = M[i];
      uint32 r = R[i]+R[i+1]*m0;
      uint32 m = M[i+1]*m0;
      while (m >= 16384) {
        *out++ = r;
        r >>= 8;
        m = (m+255)>>8;
      }
      R2[i/2] = r;
      M2[i/2] = m;
    }
    if (i < len) {
      R2[i/2] = R[i];
      M2[i/2] = M[i];
    }
    Encode(out,R2,M2,(len+1)/2);
  }
}
