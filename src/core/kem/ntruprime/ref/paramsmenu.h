/* Selects the per-parameter-set paramsmenu.h (libpqc-dyber). */
#ifndef PQC_SNTRUP_SELECT_PARAMSMENU_H
#define PQC_SNTRUP_SELECT_PARAMSMENU_H
#if SNTRUP_P == 761
#include "sntrup761/paramsmenu.h"
#elif SNTRUP_P == 857
#include "sntrup857/paramsmenu.h"
#elif SNTRUP_P == 953
#include "sntrup953/paramsmenu.h"
#elif SNTRUP_P == 1013
#include "sntrup1013/paramsmenu.h"
#elif SNTRUP_P == 1277
#include "sntrup1277/paramsmenu.h"
#else
#error "SNTRUP_P must be one of 761, 857, 953, 1013, 1277"
#endif
#endif
