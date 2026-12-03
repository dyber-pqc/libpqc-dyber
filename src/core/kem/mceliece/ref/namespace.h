/* libpqc-dyber: per-parameter-set prefixes for the vendored Classic McEliece symbols. */
#ifndef PQC_MCELIECE_NAMESPACE_H
#define PQC_MCELIECE_NAMESPACE_H
#ifndef MCELIECE_PARAM
#error "MCELIECE_PARAM must name the parameter set, e.g. 348864"
#endif
#define MCELIECE_NS_(p, x) pqc_mceliece##p##_##x
#define MCELIECE_NS2_(p, x) MCELIECE_NS_(p, x)
#define CRYPTO_NAMESPACE(x) MCELIECE_NS2_(MCELIECE_PARAM, x)
#endif
