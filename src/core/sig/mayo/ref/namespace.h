/* libpqc-dyber: per-parameter-set prefixes for the vendored MAYO symbols. */
#ifndef PQC_MAYO_NAMESPACE_H
#define PQC_MAYO_NAMESPACE_H
#define MAYO_NS_(l, x) pqc_mayo##l##_##x
#define MAYO_NS2_(l, x) MAYO_NS_(l, x)
#define MAYO_NS(x) MAYO_NS2_(MAYO_LEVEL, x)
#define AES_128_CTR MAYO_NS(AES_128_CTR)
#define mayo_secure_clear MAYO_NS(mayo_secure_clear)
#define mayo_secure_free MAYO_NS(mayo_secure_free)
#define uint32_t_blocker MAYO_NS(uint32_t_blocker)
#define uint64_t_blocker MAYO_NS(uint64_t_blocker)
#define unsigned_char_blocker MAYO_NS(unsigned_char_blocker)
#endif
