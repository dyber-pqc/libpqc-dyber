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
#include "crypto_sort_uint32.h"

static void minmax(uint32 *x,uint32 *y)
{
  uint32 xi = *x;
  uint32 yi = *y;
  uint32 xy = xi ^ yi;
  uint32 c = yi - xi;
  c ^= xy & (c ^ yi ^ 0x80000000);
  c >>= 31;
  c = -c;
  c &= xy;
  *x = xi ^ c;
  *y = yi ^ c;
}

void crypto_sort_uint32(uint32 *x,int n)
{
  int top,p,q,i;

  if (n < 2) return;
  top = 1;
  while (top < n - top) top += top;

  for (p = top;p > 0;p >>= 1) {
    for (i = 0;i < n - p;++i)
      if (!(i & p))
        minmax(x + i,x + i + p);
    for (q = top;q > p;q >>= 1)
      for (i = 0;i < n - q;++i)
        if (!(i & p))
          minmax(x + i + p,x + i + q);
  }
}
