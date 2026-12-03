/*
 * libpqc-dyber: crypto_declassify() is the library's ctgrind annotation
 * (core/common/ct_check.h); it compiles to nothing outside a
 * PQC_CT_TESTING build. The reference declassifies only the outcome of
 * its rejection-sampling and retry tests.
 */
#ifndef crypto_declassify_h
#define crypto_declassify_h

#include "core/common/ct_check.h"

#define crypto_declassify(x,n) PQC_CT_DECLASSIFY((x),(n))

#endif
