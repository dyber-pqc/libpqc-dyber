/*
 * libpqc-dyber: per-parameter-set prefixes for the vendored NTRU symbols.
 * The reference declares every external symbol through CRYPTO_NAMESPACE
 * (vendor_ntru.py checks this); NTRU_SET is the set's name, e.g.
 * ntruhps2048509, so poly_Rq_mul becomes pqc_ntruhps2048509_poly_Rq_mul.
 */
#ifndef PQC_NTRU_NAMESPACE_H
#define PQC_NTRU_NAMESPACE_H
#define NTRU_NS_(set, x) pqc_##set##_##x
#define NTRU_NS2_(set, x) NTRU_NS_(set, x)
#define CRYPTO_NAMESPACE(x) NTRU_NS2_(NTRU_SET, x)
#endif
