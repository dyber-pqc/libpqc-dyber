/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file algorithms.h
 * @brief Algorithm names and enumeration.
 *
 * The name macros below are the strings pqc_kem_new() and pqc_sig_new()
 * accept. A name is defined whether or not the algorithm was built: use
 * pqc_kem_is_enabled() / pqc_sig_is_enabled() or the enumeration
 * functions to see what this build offers. Names are stable across
 * releases (docs/STABILITY.md).
 *
 * @par Thread safety
 * Every function here is thread-safe; the registries are filled once, on
 * first use. The enumeration depends on pqc_set_experimental(), which
 * should not change while another thread enumerates.
 */

#ifndef PQC_ALGORITHMS_H
#define PQC_ALGORITHMS_H

#include "pqc/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* KEM algorithm names                                                         */
/* -------------------------------------------------------------------------- */

/** @name ML-KEM (FIPS 203)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_ML_KEM_512      "ML-KEM-512"
#define PQC_KEM_ML_KEM_768      "ML-KEM-768"
#define PQC_KEM_ML_KEM_1024     "ML-KEM-1024"
/** @} */

/** @name HQC (selected by NIST; FIPS 207 pending)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_HQC_128         "HQC-128"
#define PQC_KEM_HQC_192         "HQC-192"
#define PQC_KEM_HQC_256         "HQC-256"
/** @} */

/** @name BIKE (NIST round 4)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_BIKE_L1         "BIKE-L1"
#define PQC_KEM_BIKE_L3         "BIKE-L3"
#define PQC_KEM_BIKE_L5         "BIKE-L5"
/** @} */

/** @name Classic McEliece (NIST round 4)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_MCELIECE_348864     "Classic-McEliece-348864"
#define PQC_KEM_MCELIECE_460896     "Classic-McEliece-460896"
#define PQC_KEM_MCELIECE_6688128    "Classic-McEliece-6688128"
#define PQC_KEM_MCELIECE_6960119    "Classic-McEliece-6960119"
#define PQC_KEM_MCELIECE_8192128    "Classic-McEliece-8192128"
/** @} */

/** @name FrodoKEM
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_FRODO_640_AES       "FrodoKEM-640-AES"
#define PQC_KEM_FRODO_640_SHAKE     "FrodoKEM-640-SHAKE"
#define PQC_KEM_FRODO_976_AES       "FrodoKEM-976-AES"
#define PQC_KEM_FRODO_976_SHAKE     "FrodoKEM-976-SHAKE"
#define PQC_KEM_FRODO_1344_AES      "FrodoKEM-1344-AES"
#define PQC_KEM_FRODO_1344_SHAKE    "FrodoKEM-1344-SHAKE"
/** @} */

/** @name NTRU (NIST round 3)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_NTRU_HPS_2048_509   "NTRU-HPS-2048-509"
#define PQC_KEM_NTRU_HPS_2048_677   "NTRU-HPS-2048-677"
#define PQC_KEM_NTRU_HPS_4096_821   "NTRU-HPS-4096-821"
#define PQC_KEM_NTRU_HRSS_701       "NTRU-HRSS-701"
/** @} */

/** @name Streamlined NTRU Prime (NIST round 3)
 *  @{ */
/** Algorithm name for pqc_kem_new(). */
#define PQC_KEM_NTRUPRIME_SNTRUP761     "sntrup761"
#define PQC_KEM_NTRUPRIME_SNTRUP857     "sntrup857"
#define PQC_KEM_NTRUPRIME_SNTRUP953     "sntrup953"
#define PQC_KEM_NTRUPRIME_SNTRUP1013    "sntrup1013"
#define PQC_KEM_NTRUPRIME_SNTRUP1277    "sntrup1277"
/** @} */

/** @name Hybrid KEMs (pqc/hybrid.h)
 *  @{ */
/** X25519MLKEM768, the TLS 1.3 hybrid group 0x11EC (RFC 10024). Interoperable. */
#define PQC_KEM_X25519MLKEM768      "X25519MLKEM768"
/** SecP256r1MLKEM768, the TLS 1.3 hybrid group 0x11EB (RFC 10024). Interoperable. */
#define PQC_KEM_SECP256R1MLKEM768   "SecP256r1MLKEM768"
/** X-Wing (draft-connolly-cfrg-xwing-kem-11). Interoperable. */
#define PQC_KEM_XWING               "X-Wing"
/** Deprecated: the library's own combiner, which no other implementation
 *  speaks; use X25519MLKEM768 (TLS) or X-Wing. See docs/algorithms/hybrids.md. */
#define PQC_KEM_HYBRID_MLKEM768_X25519  "ML-KEM-768+X25519"
#define PQC_KEM_HYBRID_MLKEM1024_P256   "ML-KEM-1024+P256"
/** @} */

/* -------------------------------------------------------------------------- */
/* Signature algorithm names                                                   */
/* -------------------------------------------------------------------------- */

/** @name ML-DSA (FIPS 204)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_ML_DSA_44       "ML-DSA-44"
#define PQC_SIG_ML_DSA_65       "ML-DSA-65"
#define PQC_SIG_ML_DSA_87       "ML-DSA-87"
/** @} */

/** @name SLH-DSA (FIPS 205)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_SLH_DSA_SHA2_128S   "SLH-DSA-SHA2-128s"
#define PQC_SIG_SLH_DSA_SHA2_128F   "SLH-DSA-SHA2-128f"
#define PQC_SIG_SLH_DSA_SHA2_192S   "SLH-DSA-SHA2-192s"
#define PQC_SIG_SLH_DSA_SHA2_192F   "SLH-DSA-SHA2-192f"
#define PQC_SIG_SLH_DSA_SHA2_256S   "SLH-DSA-SHA2-256s"
#define PQC_SIG_SLH_DSA_SHA2_256F   "SLH-DSA-SHA2-256f"
#define PQC_SIG_SLH_DSA_SHAKE_128S  "SLH-DSA-SHAKE-128s"
#define PQC_SIG_SLH_DSA_SHAKE_128F  "SLH-DSA-SHAKE-128f"
#define PQC_SIG_SLH_DSA_SHAKE_192S  "SLH-DSA-SHAKE-192s"
#define PQC_SIG_SLH_DSA_SHAKE_192F  "SLH-DSA-SHAKE-192f"
#define PQC_SIG_SLH_DSA_SHAKE_256S  "SLH-DSA-SHAKE-256s"
#define PQC_SIG_SLH_DSA_SHAKE_256F  "SLH-DSA-SHAKE-256f"
/** @} */

/** @name FN-DSA (Falcon round 3; FIPS 206 pending)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_FN_DSA_512      "FN-DSA-512"
#define PQC_SIG_FN_DSA_1024     "FN-DSA-1024"
/** @} */

/** @name SPHINCS+ (round 3 names for SLH-DSA)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_SPHINCS_SHA2_128S    "SPHINCS+-SHA2-128s"
#define PQC_SIG_SPHINCS_SHA2_128F    "SPHINCS+-SHA2-128f"
#define PQC_SIG_SPHINCS_SHA2_192S    "SPHINCS+-SHA2-192s"
#define PQC_SIG_SPHINCS_SHA2_192F    "SPHINCS+-SHA2-192f"
#define PQC_SIG_SPHINCS_SHA2_256S    "SPHINCS+-SHA2-256s"
#define PQC_SIG_SPHINCS_SHA2_256F    "SPHINCS+-SHA2-256f"
#define PQC_SIG_SPHINCS_SHAKE_128S   "SPHINCS+-SHAKE-128s"
#define PQC_SIG_SPHINCS_SHAKE_128F   "SPHINCS+-SHAKE-128f"
#define PQC_SIG_SPHINCS_SHAKE_192S   "SPHINCS+-SHAKE-192s"
#define PQC_SIG_SPHINCS_SHAKE_192F   "SPHINCS+-SHAKE-192f"
#define PQC_SIG_SPHINCS_SHAKE_256S   "SPHINCS+-SHAKE-256s"
#define PQC_SIG_SPHINCS_SHAKE_256F   "SPHINCS+-SHAKE-256f"
/** @} */

/** @name MAYO (NIST additional signatures, round 2)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_MAYO_1          "MAYO-1"
#define PQC_SIG_MAYO_2          "MAYO-2"
#define PQC_SIG_MAYO_3          "MAYO-3"
#define PQC_SIG_MAYO_5          "MAYO-5"
/** @} */

/** @name UOV (NIST additional signatures, round 2)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_UOV_I           "UOV-Is"
#define PQC_SIG_UOV_III         "UOV-IIIs"
#define PQC_SIG_UOV_V           "UOV-Vs"
/** @} */

/** @name SNOVA (NIST additional signatures, round 2)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_SNOVA_24_5_4    "SNOVA-24-5-4"
#define PQC_SIG_SNOVA_25_8_3    "SNOVA-25-8-3"
#define PQC_SIG_SNOVA_28_17_3   "SNOVA-28-17-3"
/** @} */

/** @name CROSS (NIST additional signatures, round 2)
 *  @{ */
/** Algorithm name for pqc_sig_new(). */
#define PQC_SIG_CROSS_RSDP_128_FAST     "CROSS-RSDP-128-fast"
#define PQC_SIG_CROSS_RSDP_128_SMALL    "CROSS-RSDP-128-small"
#define PQC_SIG_CROSS_RSDP_192_FAST     "CROSS-RSDP-192-fast"
#define PQC_SIG_CROSS_RSDP_192_SMALL    "CROSS-RSDP-192-small"
#define PQC_SIG_CROSS_RSDP_256_FAST     "CROSS-RSDP-256-fast"
#define PQC_SIG_CROSS_RSDP_256_SMALL    "CROSS-RSDP-256-small"
/** @} */

/** @name LMS (RFC 8554, stateful)
 *  @{ */
/** Algorithm name for pqc_sig_new(); sign with pqc_sig_sign_stateful(). */
#define PQC_SIG_LMS_SHA256_H10      "LMS-SHA256-H10"
#define PQC_SIG_LMS_SHA256_H15      "LMS-SHA256-H15"
#define PQC_SIG_LMS_SHA256_H20      "LMS-SHA256-H20"
#define PQC_SIG_LMS_SHA256_H25      "LMS-SHA256-H25"
/** @} */

/** @name XMSS (RFC 8391, stateful)
 *  @{ */
/** Algorithm name for pqc_sig_new(); sign with pqc_sig_sign_stateful(). */
#define PQC_SIG_XMSS_SHA2_10_256    "XMSS-SHA2-10-256"
#define PQC_SIG_XMSS_SHA2_16_256    "XMSS-SHA2-16-256"
#define PQC_SIG_XMSS_SHA2_20_256    "XMSS-SHA2-20-256"
/** @} */

/** @name Hybrid signatures (pqc/hybrid.h)
 *  @{ */
/** Composite ML-DSA-44 with Ed25519 (RFC 10073). Interoperable. */
#define PQC_SIG_MLDSA44_ED25519_SHA512     "MLDSA44-Ed25519-SHA512"
/** Composite ML-DSA-44 with ECDSA P-256 (RFC 10073). Interoperable. */
#define PQC_SIG_MLDSA44_ECDSA_P256_SHA256  "MLDSA44-ECDSA-P256-SHA256"
/** Composite ML-DSA-65 with Ed25519 (RFC 10073). Interoperable. */
#define PQC_SIG_MLDSA65_ED25519_SHA512     "MLDSA65-Ed25519-SHA512"
/** Composite ML-DSA-65 with ECDSA P-256 (RFC 10073). Interoperable. */
#define PQC_SIG_MLDSA65_ECDSA_P256_SHA512  "MLDSA65-ECDSA-P256-SHA512"
/** Deprecated: the library's own concatenation, which no other implementation
 *  verifies and whose halves can be separated; use the Composite ML-DSA names.
 *  See docs/algorithms/hybrids.md. */
#define PQC_SIG_HYBRID_MLDSA65_ED25519  "ML-DSA-65+Ed25519"
#define PQC_SIG_HYBRID_MLDSA87_P256     "ML-DSA-87+P256"
/** @} */

/* -------------------------------------------------------------------------- */
/* Algorithm enumeration                                                       */
/* -------------------------------------------------------------------------- */

/** @brief Description of an algorithm, filled by pqc_algorithm_info(). */
typedef struct {
    const char *name;                       /**< The algorithm's name (static string). */
    pqc_alg_type_t type;                    /**< KEM, signature, stateful signature or hybrid. */
    pqc_security_level_t security_level;    /**< NIST security category. */
    const char *nist_standard;              /**< The standard or submission implemented (static string). */
    int enabled;                            /**< 1: available in this build (always 1 when pqc_algorithm_info() succeeds). */
} pqc_algorithm_info_t;

/**
 * @brief Number of KEMs available: built, and not hidden as experimental.
 * @return The count; pqc_kem_algorithm_name() accepts 0 to count - 1.
 */
PQC_API int pqc_kem_algorithm_count(void);

/**
 * @brief Name of the KEM at a position in the enumeration.
 * @param index 0 to pqc_kem_algorithm_count() - 1.
 * @return A static string, or NULL if @p index is out of range.
 */
PQC_API const char *pqc_kem_algorithm_name(int index);

/**
 * @brief Whether pqc_kem_new() accepts a name.
 * @param algorithm A KEM name; NULL returns 0.
 * @return 1 if the KEM is built and visible, 0 otherwise.
 */
PQC_API int pqc_kem_is_enabled(const char *algorithm);

/**
 * @brief Whether a KEM is built in and experimental (see
 *        pqc_set_experimental()), whether or not experimental algorithms
 *        are currently shown.
 * @param algorithm A KEM name; NULL returns 0.
 * @return 1 if experimental, 0 otherwise (also if not built).
 */
PQC_API int pqc_kem_is_experimental(const char *algorithm);

/**
 * @brief Number of signature schemes available: built, and not hidden as
 *        experimental. Includes the stateful and hybrid schemes.
 * @return The count; pqc_sig_algorithm_name() accepts 0 to count - 1.
 */
PQC_API int pqc_sig_algorithm_count(void);

/**
 * @brief Name of the signature scheme at a position in the enumeration.
 * @param index 0 to pqc_sig_algorithm_count() - 1.
 * @return A static string, or NULL if @p index is out of range.
 */
PQC_API const char *pqc_sig_algorithm_name(int index);

/**
 * @brief Whether pqc_sig_new() accepts a name.
 * @param algorithm A signature scheme name; NULL returns 0.
 * @return 1 if the scheme is built and visible, 0 otherwise.
 */
PQC_API int pqc_sig_is_enabled(const char *algorithm);

/**
 * @brief Whether a signature scheme is built in and experimental (see
 *        pqc_set_experimental()), whether or not experimental algorithms
 *        are currently shown.
 * @param algorithm A signature scheme name; NULL returns 0.
 * @return 1 if experimental, 0 otherwise (also if not built).
 */
PQC_API int pqc_sig_is_experimental(const char *algorithm);

/**
 * @brief Describe an available algorithm, KEM or signature.
 * @param name The algorithm's name.
 * @param info Output.
 * @return ::PQC_OK; ::PQC_ERROR_INVALID_ARGUMENT if a pointer is NULL;
 *         ::PQC_ERROR_NOT_SUPPORTED if pqc_kem_new() and pqc_sig_new()
 *         would both refuse @p name (unknown, not built, or hidden as
 *         experimental). @p info is written only on success.
 */
PQC_API pqc_status_t pqc_algorithm_info(const char *name, pqc_algorithm_info_t *info);

#ifdef __cplusplus
}
#endif

#endif /* PQC_ALGORITHMS_H */
