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
#include "Decode.h"

void Decode(uint16 *out,const unsigned char *S,const uint16 *M,long long len)
{
  if (len == 1) {
    if (M[0] == 1)
      *out = 0;
    else if (M[0] <= 256)
      *out = uint32_mod_uint14(S[0],M[0]);
    else
      *out = uint32_mod_uint14(S[0]+(((uint16)S[1])<<8),M[0]);
  }
  if (len > 1) {
    /* libpqc-dyber: fixed sizes instead of (len+1)/2 and len/2, as len <= SNTRUP_P */
    uint16 R2[(SNTRUP_P+1)/2];
    uint16 M2[(SNTRUP_P+1)/2];
    uint16 bottomr[SNTRUP_P/2];
    uint32 bottomt[SNTRUP_P/2];
    long long i;
    for (i = 0;i < len-1;i += 2) {
      uint32 m = M[i]*(uint32) M[i+1];
      if (m > 256*16383) {
        bottomt[i/2] = 256*256;
        bottomr[i/2] = S[0]+256*S[1];
        S += 2;
        M2[i/2] = (((m+255)>>8)+255)>>8;
      } else if (m >= 16384) {
        bottomt[i/2] = 256;
        bottomr[i/2] = S[0];
        S += 1;
        M2[i/2] = (m+255)>>8;
      } else {
        bottomt[i/2] = 1;
        bottomr[i/2] = 0;
        M2[i/2] = m;
      }
    }
    if (i < len)
      M2[i/2] = M[i];
    Decode(R2,S,M2,(len+1)/2);
    for (i = 0;i < len-1;i += 2) {
      uint32 r = bottomr[i/2];
      uint32 r1;
      uint16 r0;
      r += bottomt[i/2]*R2[i/2];
      uint32_divmod_uint14(&r1,&r0,r,M[i]);
      r1 = uint32_mod_uint14(r1,M[i+1]); /* only needed for invalid inputs */
      *out++ = r0;
      *out++ = r1;
    }
    if (i < len)
      *out++ = R2[i/2];
  }
}
