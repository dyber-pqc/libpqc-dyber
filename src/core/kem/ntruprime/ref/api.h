/* Selects the per-parameter-set api.h (libpqc-dyber). */
#ifndef PQC_SNTRUP_SELECT_API_H
#define PQC_SNTRUP_SELECT_API_H
#if SNTRUP_P == 761
#include "sntrup761/api.h"
#elif SNTRUP_P == 857
#include "sntrup857/api.h"
#elif SNTRUP_P == 953
#include "sntrup953/api.h"
#elif SNTRUP_P == 1013
#include "sntrup1013/api.h"
#elif SNTRUP_P == 1277
#include "sntrup1277/api.h"
#else
#error "SNTRUP_P must be one of 761, 857, 953, 1013, 1277"
#endif
#endif
