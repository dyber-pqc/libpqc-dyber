/* Selects the per-parameter-set params.h (libpqc-dyber). */
#ifndef PQC_NTRU_SELECT_PARAMS_H
#define PQC_NTRU_SELECT_PARAMS_H
#if NTRU_SET_ID == 1
#include "ntruhps2048509/params.h"
#elif NTRU_SET_ID == 2
#include "ntruhps2048677/params.h"
#elif NTRU_SET_ID == 3
#include "ntruhps4096821/params.h"
#elif NTRU_SET_ID == 4
#include "ntruhrss701/params.h"
#else
#error "NTRU_SET_ID must be 1 to 4"
#endif
#endif
