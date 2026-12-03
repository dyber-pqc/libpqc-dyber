/* Selects the mod-q packing for the parameter set's q (libpqc-dyber). */
#include "params.h"
#if NTRU_Q == 2048
#include "packq2048.c"
#elif NTRU_Q == 4096
#include "packq4096.c"
#elif NTRU_Q == 8192
#include "packq8192.c"
#else
#error "no packing for this NTRU_Q"
#endif
