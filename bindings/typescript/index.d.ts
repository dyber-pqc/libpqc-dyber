/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * TypeScript declarations for @dyber/pqc (bindings/javascript).
 *
 * @dyber/pqc is plain JavaScript; this package declares its module. Load
 * the declarations once, either in tsconfig.json:
 *
 *   { "compilerOptions": { "types": ["node", "@dyber/pqc-types"] } }
 *
 * or with a reference in any source file:
 *
 *   /// <reference types="@dyber/pqc-types" />
 *
 * then `import { KEM, Signature } from '@dyber/pqc'` is typed.
 */

/// <reference types="node" />

declare module '@dyber/pqc' {
    /** Byte input: a Buffer or any Uint8Array. */
    export type Bytes = Uint8Array;

    /** KEM keypair. */
    export interface KEMKeyPair {
        publicKey: Buffer;
        secretKey: Buffer;
    }

    /** KEM encapsulation result. */
    export interface KEMEncapsResult {
        ciphertext: Buffer;
        sharedSecret: Buffer;
    }

    /** Signature keypair. */
    export interface SignatureKeyPair {
        publicKey: Buffer;
        secretKey: Buffer;
    }

    /** libpqc status values (pqc_status_t). */
    export const Status: {
        readonly PQC_OK: 0;
        readonly PQC_ERROR: -1;
        readonly PQC_ERROR_INVALID_ARGUMENT: -2;
        readonly PQC_ERROR_ALLOC: -3;
        readonly PQC_ERROR_NOT_SUPPORTED: -4;
        readonly PQC_ERROR_INVALID_KEY: -5;
        readonly PQC_ERROR_VERIFICATION_FAILED: -6;
        readonly PQC_ERROR_DECAPSULATION_FAILED: -7;
        readonly PQC_ERROR_RNG_FAILED: -8;
        readonly PQC_ERROR_BUFFER_TOO_SMALL: -9;
        readonly PQC_ERROR_INTERNAL: -10;
        readonly PQC_ERROR_STATE_EXHAUSTED: -11;
        readonly PQC_ERROR_STATE_PERSIST_FAILED: -12;
    };

    /** Name of a libpqc status, e.g. "PQC_ERROR_NOT_SUPPORTED". */
    export type StatusCode = Exclude<keyof typeof Status, 'PQC_OK'>;

    /** An error reported by libpqc. */
    export class PQCError extends Error {
        constructor(message: string, status: number, code: StatusCode);
        readonly name: 'PQCError';
        /** The pqc_status_t value, e.g. -4. */
        readonly status: number;
        /** The status name, e.g. "PQC_ERROR_NOT_SUPPORTED". */
        readonly code: StatusCode;
    }

    /** Key Encapsulation Mechanism. */
    export class KEM {
        /** @throws {PQCError} PQC_ERROR_NOT_SUPPORTED for an unknown algorithm */
        constructor(algorithm: string);

        readonly algorithm: string;
        readonly publicKeySize: number;
        readonly secretKeySize: number;
        readonly ciphertextSize: number;
        readonly sharedSecretSize: number;
        /** NIST security level, 1-5. */
        readonly securityLevel: number;

        /** Generate a keypair. */
        keygen(): KEMKeyPair;
        /** Encapsulate a fresh shared secret to a public key. */
        encaps(publicKey: Bytes): KEMEncapsResult;
        /** Recover the shared secret from a ciphertext. */
        decaps(ciphertext: Bytes, secretKey: Bytes): Buffer;
        /** No native state is held; kept for API compatibility. */
        free(): void;
    }

    /** Digital signature scheme. */
    export class Signature {
        /** @throws {PQCError} PQC_ERROR_NOT_SUPPORTED for an unknown algorithm */
        constructor(algorithm: string);

        readonly algorithm: string;
        readonly publicKeySize: number;
        readonly secretKeySize: number;
        readonly maxSignatureSize: number;
        /** NIST security level, 1-5. */
        readonly securityLevel: number;
        /** True for LMS and XMSS, which sign with signStateful(). */
        readonly isStateful: boolean;

        /** Generate a keypair. */
        keygen(): SignatureKeyPair;
        /**
         * Sign a message (stateless algorithms).
         * @throws {PQCError} PQC_ERROR_NOT_SUPPORTED for a stateful algorithm
         */
        sign(message: Bytes, secretKey: Bytes): Buffer;
        /**
         * Sign with a stateful algorithm (LMS, XMSS). `secretKey` is updated
         * in place; store it before releasing the signature.
         * @throws {PQCError} PQC_ERROR_STATE_EXHAUSTED once all one-time keys are used
         */
        signStateful(message: Bytes, secretKey: Bytes): Buffer;
        /** True if the signature is valid. */
        verify(message: Bytes, signature: Bytes, publicKey: Bytes): boolean;
        /** No native state is held; kept for API compatibility. */
        free(): void;
    }

    /** Alias of KEM. */
    export const Kem: typeof KEM;

    /** Initialise libpqc (loading the module already does). */
    export function init(): void;
    /** No-op, for symmetry with the C API. */
    export function cleanup(): void;
    /** The libpqc version, e.g. "0.3.2". */
    export function version(): string;
    /** Names of the KEM algorithms this build supports. */
    export function kemAlgorithms(): string[];
    /** Names of the signature algorithms this build supports. */
    export function sigAlgorithms(): string[];
    /** Alias of kemAlgorithms. */
    export function kemAlgorithmNames(): string[];
    /** Alias of sigAlgorithms. */
    export function sigAlgorithmNames(): string[];

    /** KEM algorithm names (PQC_KEM_* in include/pqc/algorithms.h). */
    export const KEM_ALGORITHMS: {
        readonly ML_KEM_512: 'ML-KEM-512';
        readonly ML_KEM_768: 'ML-KEM-768';
        readonly ML_KEM_1024: 'ML-KEM-1024';
        readonly HQC_128: 'HQC-128';
        readonly HQC_192: 'HQC-192';
        readonly HQC_256: 'HQC-256';
        readonly BIKE_L1: 'BIKE-L1';
        readonly BIKE_L3: 'BIKE-L3';
        readonly BIKE_L5: 'BIKE-L5';
        readonly MCELIECE_348864: 'Classic-McEliece-348864';
        readonly MCELIECE_460896: 'Classic-McEliece-460896';
        readonly MCELIECE_6688128: 'Classic-McEliece-6688128';
        readonly MCELIECE_6960119: 'Classic-McEliece-6960119';
        readonly MCELIECE_8192128: 'Classic-McEliece-8192128';
        readonly FRODO_640_AES: 'FrodoKEM-640-AES';
        readonly FRODO_640_SHAKE: 'FrodoKEM-640-SHAKE';
        readonly FRODO_976_AES: 'FrodoKEM-976-AES';
        readonly FRODO_976_SHAKE: 'FrodoKEM-976-SHAKE';
        readonly FRODO_1344_AES: 'FrodoKEM-1344-AES';
        readonly FRODO_1344_SHAKE: 'FrodoKEM-1344-SHAKE';
        readonly NTRU_HPS_2048_509: 'NTRU-HPS-2048-509';
        readonly NTRU_HPS_2048_677: 'NTRU-HPS-2048-677';
        readonly NTRU_HPS_4096_821: 'NTRU-HPS-4096-821';
        readonly NTRU_HRSS_701: 'NTRU-HRSS-701';
        readonly NTRUPRIME_SNTRUP761: 'sntrup761';
        readonly NTRUPRIME_SNTRUP857: 'sntrup857';
        readonly NTRUPRIME_SNTRUP953: 'sntrup953';
        readonly NTRUPRIME_SNTRUP1013: 'sntrup1013';
        readonly NTRUPRIME_SNTRUP1277: 'sntrup1277';
        readonly X25519MLKEM768: 'X25519MLKEM768';
        readonly SECP256R1MLKEM768: 'SecP256r1MLKEM768';
        readonly XWING: 'X-Wing';
        readonly HYBRID_MLKEM768_X25519: 'ML-KEM-768+X25519';
        readonly HYBRID_MLKEM1024_P256: 'ML-KEM-1024+P256';
    };

    /** Signature algorithm names (PQC_SIG_* in include/pqc/algorithms.h). */
    export const SIG_ALGORITHMS: {
        readonly ML_DSA_44: 'ML-DSA-44';
        readonly ML_DSA_65: 'ML-DSA-65';
        readonly ML_DSA_87: 'ML-DSA-87';
        readonly SLH_DSA_SHA2_128S: 'SLH-DSA-SHA2-128s';
        readonly SLH_DSA_SHA2_128F: 'SLH-DSA-SHA2-128f';
        readonly SLH_DSA_SHA2_192S: 'SLH-DSA-SHA2-192s';
        readonly SLH_DSA_SHA2_192F: 'SLH-DSA-SHA2-192f';
        readonly SLH_DSA_SHA2_256S: 'SLH-DSA-SHA2-256s';
        readonly SLH_DSA_SHA2_256F: 'SLH-DSA-SHA2-256f';
        readonly SLH_DSA_SHAKE_128S: 'SLH-DSA-SHAKE-128s';
        readonly SLH_DSA_SHAKE_128F: 'SLH-DSA-SHAKE-128f';
        readonly SLH_DSA_SHAKE_192S: 'SLH-DSA-SHAKE-192s';
        readonly SLH_DSA_SHAKE_192F: 'SLH-DSA-SHAKE-192f';
        readonly SLH_DSA_SHAKE_256S: 'SLH-DSA-SHAKE-256s';
        readonly SLH_DSA_SHAKE_256F: 'SLH-DSA-SHAKE-256f';
        readonly FN_DSA_512: 'FN-DSA-512';
        readonly FN_DSA_1024: 'FN-DSA-1024';
        readonly SPHINCS_SHA2_128S: 'SPHINCS+-SHA2-128s';
        readonly SPHINCS_SHA2_128F: 'SPHINCS+-SHA2-128f';
        readonly SPHINCS_SHA2_192S: 'SPHINCS+-SHA2-192s';
        readonly SPHINCS_SHA2_192F: 'SPHINCS+-SHA2-192f';
        readonly SPHINCS_SHA2_256S: 'SPHINCS+-SHA2-256s';
        readonly SPHINCS_SHA2_256F: 'SPHINCS+-SHA2-256f';
        readonly SPHINCS_SHAKE_128S: 'SPHINCS+-SHAKE-128s';
        readonly SPHINCS_SHAKE_128F: 'SPHINCS+-SHAKE-128f';
        readonly SPHINCS_SHAKE_192S: 'SPHINCS+-SHAKE-192s';
        readonly SPHINCS_SHAKE_192F: 'SPHINCS+-SHAKE-192f';
        readonly SPHINCS_SHAKE_256S: 'SPHINCS+-SHAKE-256s';
        readonly SPHINCS_SHAKE_256F: 'SPHINCS+-SHAKE-256f';
        readonly MAYO_1: 'MAYO-1';
        readonly MAYO_2: 'MAYO-2';
        readonly MAYO_3: 'MAYO-3';
        readonly MAYO_5: 'MAYO-5';
        readonly UOV_I: 'UOV-Is';
        readonly UOV_III: 'UOV-IIIs';
        readonly UOV_V: 'UOV-Vs';
        readonly SNOVA_24_5_4: 'SNOVA-24-5-4';
        readonly SNOVA_25_8_3: 'SNOVA-25-8-3';
        readonly SNOVA_28_17_3: 'SNOVA-28-17-3';
        readonly CROSS_RSDP_128_FAST: 'CROSS-RSDP-128-fast';
        readonly CROSS_RSDP_128_SMALL: 'CROSS-RSDP-128-small';
        readonly CROSS_RSDP_192_FAST: 'CROSS-RSDP-192-fast';
        readonly CROSS_RSDP_192_SMALL: 'CROSS-RSDP-192-small';
        readonly CROSS_RSDP_256_FAST: 'CROSS-RSDP-256-fast';
        readonly CROSS_RSDP_256_SMALL: 'CROSS-RSDP-256-small';
        readonly LMS_SHA256_H10: 'LMS-SHA256-H10';
        readonly LMS_SHA256_H15: 'LMS-SHA256-H15';
        readonly LMS_SHA256_H20: 'LMS-SHA256-H20';
        readonly LMS_SHA256_H25: 'LMS-SHA256-H25';
        readonly XMSS_SHA2_10_256: 'XMSS-SHA2-10-256';
        readonly XMSS_SHA2_16_256: 'XMSS-SHA2-16-256';
        readonly XMSS_SHA2_20_256: 'XMSS-SHA2-20-256';
        readonly MLDSA44_ED25519_SHA512: 'MLDSA44-Ed25519-SHA512';
        readonly MLDSA44_ECDSA_P256_SHA256: 'MLDSA44-ECDSA-P256-SHA256';
        readonly MLDSA65_ED25519_SHA512: 'MLDSA65-Ed25519-SHA512';
        readonly MLDSA65_ECDSA_P256_SHA512: 'MLDSA65-ECDSA-P256-SHA512';
        readonly HYBRID_MLDSA65_ED25519: 'ML-DSA-65+Ed25519';
        readonly HYBRID_MLDSA87_P256: 'ML-DSA-87+P256';
    };
}
