/* libpqc-dyber: per-parameter-set prefixes for the vendored sntrup symbols. */
#ifndef PQC_SNTRUP_NAMESPACE_H
#define PQC_SNTRUP_NAMESPACE_H
#define SNTRUP_NS_(n, x) pqc_sntrup##n##_##x
#define SNTRUP_NS2_(n, x) SNTRUP_NS_(n, x)
#define CRYPTO_NAMESPACE(x) SNTRUP_NS2_(SNTRUP_P, x)
#define crypto_sort_uint32 CRYPTO_NAMESPACE(crypto_sort_uint32)
#endif
