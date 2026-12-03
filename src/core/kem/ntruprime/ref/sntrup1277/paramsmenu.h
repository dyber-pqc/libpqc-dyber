/*
 * Vendored from the Streamlined NTRU Prime reference implementation
 * (NIST round-3 submission package ntruprime-20201007,
 * https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz,
 * Reference_Implementation/kem/sntrup1277), by Daniel J. Bernstein,
 * Chitchanok Chuengsatiansup, Tanja Lange and Christine van Vredendaal;
 * public domain. Changes for libpqc-dyber: the variable-length arrays
 * in Encode(), Decode() and Hash_prefix() have fixed sizes (MSVC has
 * no VLAs), HashConfirm() marks its unused pk parameter, KeyGen()
 * marks whether g was invertible public for ctgrind, Decrypt() and
 * Decap() pass their masks through a value barrier, and SHA-512
 * and the RNG come from the library (crypto_hash_sha512.h,
 * randombytes.h). See ../README.md.
 */
/* pick one of these three: */
#undef SIZE761
#undef SIZE653
#undef SIZE857
#undef SIZE953
#undef SIZE1013
#define SIZE1277

/* pick one of these two: */
#define SNTRUP /* Streamlined NTRU Prime */
#undef LPR /* NTRU LPRime */
