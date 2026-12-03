/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

package com.dyber.pqc;

/**
 * Registry of well-known algorithm name constants.
 *
 * <p>These match the C-level {@code PQC_KEM_*} and {@code PQC_SIG_*} defines
 * in {@code include/pqc/algorithms.h}. A name being listed here does not mean
 * it is enabled in the native library you load: use
 * {@link PQC#kemIsEnabled(String)} / {@link PQC#sigIsEnabled(String)} or the
 * enumeration functions. You may also pass any algorithm name string
 * directly.</p>
 */
public final class Algorithm {

    private Algorithm() {
        // non-instantiable
    }

    // ---- KEM algorithms ----

    public static final String ML_KEM_512 = "ML-KEM-512";
    public static final String ML_KEM_768 = "ML-KEM-768";
    public static final String ML_KEM_1024 = "ML-KEM-1024";
    public static final String HQC_128 = "HQC-128";
    public static final String HQC_192 = "HQC-192";
    public static final String HQC_256 = "HQC-256";
    public static final String BIKE_L1 = "BIKE-L1";
    public static final String BIKE_L3 = "BIKE-L3";
    public static final String BIKE_L5 = "BIKE-L5";
    public static final String CLASSIC_MCELIECE_348864 = "Classic-McEliece-348864";
    public static final String CLASSIC_MCELIECE_460896 = "Classic-McEliece-460896";
    public static final String CLASSIC_MCELIECE_6688128 = "Classic-McEliece-6688128";
    public static final String CLASSIC_MCELIECE_6960119 = "Classic-McEliece-6960119";
    public static final String CLASSIC_MCELIECE_8192128 = "Classic-McEliece-8192128";
    public static final String FRODO_640_AES = "FrodoKEM-640-AES";
    public static final String FRODO_640_SHAKE = "FrodoKEM-640-SHAKE";
    public static final String FRODO_976_AES = "FrodoKEM-976-AES";
    public static final String FRODO_976_SHAKE = "FrodoKEM-976-SHAKE";
    public static final String FRODO_1344_AES = "FrodoKEM-1344-AES";
    public static final String FRODO_1344_SHAKE = "FrodoKEM-1344-SHAKE";
    public static final String NTRU_HPS_2048_509 = "NTRU-HPS-2048-509";
    public static final String NTRU_HPS_2048_677 = "NTRU-HPS-2048-677";
    public static final String NTRU_HPS_4096_821 = "NTRU-HPS-4096-821";
    public static final String NTRU_HRSS_701 = "NTRU-HRSS-701";
    public static final String NTRUPRIME_SNTRUP761 = "sntrup761";
    public static final String NTRUPRIME_SNTRUP857 = "sntrup857";
    public static final String NTRUPRIME_SNTRUP953 = "sntrup953";
    public static final String NTRUPRIME_SNTRUP1013 = "sntrup1013";
    public static final String NTRUPRIME_SNTRUP1277 = "sntrup1277";

    // ---- Hybrid KEMs ----

    /** X25519MLKEM768, RFC 10024 (TLS group 0x11EC). */
    public static final String X25519MLKEM768 = "X25519MLKEM768";
    /** SecP256r1MLKEM768, RFC 10024 (TLS group 0x11EB). */
    public static final String SECP256R1MLKEM768 = "SecP256r1MLKEM768";
    /** X-Wing (draft-connolly-cfrg-xwing-kem). */
    public static final String XWING = "X-Wing";
    /** Deprecated library-specific hybrid; prefer X25519MLKEM768. */
    public static final String ML_KEM_768_X25519 = "ML-KEM-768+X25519";
    public static final String ML_KEM_1024_P256 = "ML-KEM-1024+P256";

    // ---- Signature algorithms ----

    public static final String ML_DSA_44 = "ML-DSA-44";
    public static final String ML_DSA_65 = "ML-DSA-65";
    public static final String ML_DSA_87 = "ML-DSA-87";
    public static final String SLH_DSA_SHA2_128S = "SLH-DSA-SHA2-128s";
    public static final String SLH_DSA_SHA2_128F = "SLH-DSA-SHA2-128f";
    public static final String SLH_DSA_SHA2_192S = "SLH-DSA-SHA2-192s";
    public static final String SLH_DSA_SHA2_192F = "SLH-DSA-SHA2-192f";
    public static final String SLH_DSA_SHA2_256S = "SLH-DSA-SHA2-256s";
    public static final String SLH_DSA_SHA2_256F = "SLH-DSA-SHA2-256f";
    public static final String SLH_DSA_SHAKE_128S = "SLH-DSA-SHAKE-128s";
    public static final String SLH_DSA_SHAKE_128F = "SLH-DSA-SHAKE-128f";
    public static final String SLH_DSA_SHAKE_192S = "SLH-DSA-SHAKE-192s";
    public static final String SLH_DSA_SHAKE_192F = "SLH-DSA-SHAKE-192f";
    public static final String SLH_DSA_SHAKE_256S = "SLH-DSA-SHAKE-256s";
    public static final String SLH_DSA_SHAKE_256F = "SLH-DSA-SHAKE-256f";
    public static final String FN_DSA_512 = "FN-DSA-512";
    public static final String FN_DSA_1024 = "FN-DSA-1024";
    public static final String MAYO_1 = "MAYO-1";
    public static final String MAYO_2 = "MAYO-2";
    public static final String MAYO_3 = "MAYO-3";
    public static final String MAYO_5 = "MAYO-5";
    public static final String UOV_I = "UOV-Is";
    public static final String UOV_III = "UOV-IIIs";
    public static final String UOV_V = "UOV-Vs";
    public static final String SNOVA_24_5_4 = "SNOVA-24-5-4";
    public static final String SNOVA_25_8_3 = "SNOVA-25-8-3";
    public static final String SNOVA_28_17_3 = "SNOVA-28-17-3";
    public static final String CROSS_RSDP_128_FAST = "CROSS-RSDP-128-fast";
    public static final String CROSS_RSDP_128_SMALL = "CROSS-RSDP-128-small";
    public static final String CROSS_RSDP_192_FAST = "CROSS-RSDP-192-fast";
    public static final String CROSS_RSDP_192_SMALL = "CROSS-RSDP-192-small";
    public static final String CROSS_RSDP_256_FAST = "CROSS-RSDP-256-fast";
    public static final String CROSS_RSDP_256_SMALL = "CROSS-RSDP-256-small";

    // ---- Stateful signatures (sign with Signature.signStateful) ----

    public static final String LMS_SHA256_H10 = "LMS-SHA256-H10";
    public static final String LMS_SHA256_H15 = "LMS-SHA256-H15";
    public static final String LMS_SHA256_H20 = "LMS-SHA256-H20";
    public static final String LMS_SHA256_H25 = "LMS-SHA256-H25";
    public static final String XMSS_SHA2_10_256 = "XMSS-SHA2-10-256";
    public static final String XMSS_SHA2_16_256 = "XMSS-SHA2-16-256";
    public static final String XMSS_SHA2_20_256 = "XMSS-SHA2-20-256";

    // ---- Hybrid signatures ----

    public static final String SPHINCS_SHA2_128S = "SPHINCS+-SHA2-128s";
    public static final String SPHINCS_SHA2_128F = "SPHINCS+-SHA2-128f";
    public static final String SPHINCS_SHA2_192S = "SPHINCS+-SHA2-192s";
    public static final String SPHINCS_SHA2_192F = "SPHINCS+-SHA2-192f";
    public static final String SPHINCS_SHA2_256S = "SPHINCS+-SHA2-256s";
    public static final String SPHINCS_SHA2_256F = "SPHINCS+-SHA2-256f";
    public static final String SPHINCS_SHAKE_128S = "SPHINCS+-SHAKE-128s";
    public static final String SPHINCS_SHAKE_128F = "SPHINCS+-SHAKE-128f";
    public static final String SPHINCS_SHAKE_192S = "SPHINCS+-SHAKE-192s";
    public static final String SPHINCS_SHAKE_192F = "SPHINCS+-SHAKE-192f";
    public static final String SPHINCS_SHAKE_256S = "SPHINCS+-SHAKE-256s";
    public static final String SPHINCS_SHAKE_256F = "SPHINCS+-SHAKE-256f";
    // ---- Composite ML-DSA (RFC 10073) ----

    public static final String MLDSA44_ED25519_SHA512 = "MLDSA44-Ed25519-SHA512";
    public static final String MLDSA44_ECDSA_P256_SHA256 = "MLDSA44-ECDSA-P256-SHA256";
    public static final String MLDSA65_ED25519_SHA512 = "MLDSA65-Ed25519-SHA512";
    public static final String MLDSA65_ECDSA_P256_SHA512 = "MLDSA65-ECDSA-P256-SHA512";

    /** Deprecated library-specific hybrid; prefer a composite ML-DSA. */
    public static final String ML_DSA_65_ED25519 = "ML-DSA-65+Ed25519";
    public static final String ML_DSA_87_P256 = "ML-DSA-87+P256";
}
