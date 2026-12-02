<?php
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Main PQC class providing FFI access to the native library.
 */

declare(strict_types=1);

namespace Dyber\PQC;

use FFI;

final class PQC
{
    private static ?FFI $ffi = null;

    private const HEADER_DEFS = <<<'CDEF'
    typedef int pqc_status_t;

    const char *pqc_version(void);
    int pqc_version_major(void);
    int pqc_version_minor(void);
    int pqc_version_patch(void);

    pqc_status_t pqc_init(void);
    void pqc_cleanup(void);

    const char *pqc_status_string(pqc_status_t status);

    int pqc_kem_algorithm_count(void);
    const char *pqc_kem_algorithm_name(int index);
    int pqc_kem_is_enabled(const char *algorithm);

    int pqc_sig_algorithm_count(void);
    const char *pqc_sig_algorithm_name(int index);
    int pqc_sig_is_enabled(const char *algorithm);

    typedef struct pqc_kem_s PQC_KEM;
    PQC_KEM *pqc_kem_new(const char *algorithm);
    void pqc_kem_free(PQC_KEM *kem);
    const char *pqc_kem_algorithm(const PQC_KEM *kem);
    size_t pqc_kem_public_key_size(const PQC_KEM *kem);
    size_t pqc_kem_secret_key_size(const PQC_KEM *kem);
    size_t pqc_kem_ciphertext_size(const PQC_KEM *kem);
    size_t pqc_kem_shared_secret_size(const PQC_KEM *kem);
    int pqc_kem_security_level(const PQC_KEM *kem);
    pqc_status_t pqc_kem_keygen(const PQC_KEM *kem, uint8_t *public_key, uint8_t *secret_key);
    pqc_status_t pqc_kem_encaps(const PQC_KEM *kem, uint8_t *ciphertext, uint8_t *shared_secret, const uint8_t *public_key);
    pqc_status_t pqc_kem_decaps(const PQC_KEM *kem, uint8_t *shared_secret, const uint8_t *ciphertext, const uint8_t *secret_key);

    typedef struct pqc_sig_s PQC_SIG;
    PQC_SIG *pqc_sig_new(const char *algorithm);
    void pqc_sig_free(PQC_SIG *sig);
    const char *pqc_sig_algorithm(const PQC_SIG *sig);
    size_t pqc_sig_public_key_size(const PQC_SIG *sig);
    size_t pqc_sig_secret_key_size(const PQC_SIG *sig);
    size_t pqc_sig_max_signature_size(const PQC_SIG *sig);
    int pqc_sig_security_level(const PQC_SIG *sig);
    int pqc_sig_is_stateful(const PQC_SIG *sig);
    pqc_status_t pqc_sig_keygen(const PQC_SIG *sig, uint8_t *public_key, uint8_t *secret_key);
    pqc_status_t pqc_sig_sign(const PQC_SIG *sig, uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len, const uint8_t *secret_key);
    pqc_status_t pqc_sig_verify(const PQC_SIG *sig, const uint8_t *message, size_t message_len, const uint8_t *signature, size_t signature_len, const uint8_t *public_key);
    pqc_status_t pqc_sig_sign_stateful(const PQC_SIG *sig, uint8_t *signature, size_t *signature_len, const uint8_t *message, size_t message_len, uint8_t *secret_key);
    CDEF;

    /* Status codes (include/pqc/common.h). */
    public const OK = 0;
    public const ERROR = -1;
    public const ERROR_INVALID_ARGUMENT = -2;
    public const ERROR_ALLOC = -3;
    public const ERROR_NOT_SUPPORTED = -4;
    public const ERROR_INVALID_KEY = -5;
    public const ERROR_VERIFICATION_FAILED = -6;
    public const ERROR_DECAPSULATION_FAILED = -7;
    public const ERROR_RNG_FAILED = -8;
    public const ERROR_BUFFER_TOO_SMALL = -9;
    public const ERROR_INTERNAL = -10;
    public const ERROR_STATE_EXHAUSTED = -11;

    /**
     * Get the FFI instance, initializing if needed.
     *
     * The shared library is PQC_LIB_PATH if that environment variable is
     * set, otherwise the platform's libpqc found by the dynamic loader.
     */
    public static function ffi(): FFI
    {
        if (self::$ffi === null) {
            $libName = getenv('PQC_LIB_PATH');
            if ($libName === false || $libName === '') {
                switch (PHP_OS_FAMILY) {
                    case 'Windows':
                        $libName = 'pqc.dll';
                        break;
                    case 'Darwin':
                        $libName = 'libpqc.dylib';
                        break;
                    default:
                        $libName = 'libpqc.so.0';
                }
            }
            $ffi = FFI::cdef(self::HEADER_DEFS, $libName);
            $rc = $ffi->pqc_init();
            if ($rc !== self::OK) {
                throw new PQCException('Failed to initialize libpqc: ' . $ffi->pqc_status_string($rc), $rc);
            }
            self::$ffi = $ffi;
        }
        return self::$ffi;
    }

    /**
     * Initialize the library (done implicitly on first use).
     *
     * @return int the pqc_init() status, PQC::OK on success
     */
    public static function init(): int
    {
        return self::ffi()->pqc_init();
    }

    /**
     * Human-readable text for a status code.
     */
    public static function statusString(int $status): string
    {
        return self::ffi()->pqc_status_string($status);
    }

    public static function kemIsEnabled(string $algorithm): bool
    {
        return self::ffi()->pqc_kem_is_enabled($algorithm) !== 0;
    }

    public static function sigIsEnabled(string $algorithm): bool
    {
        return self::ffi()->pqc_sig_is_enabled($algorithm) !== 0;
    }

    /**
     * @internal Copy a binary string into a native buffer (at least one
     * byte, so an empty string still yields a valid pointer).
     */
    public static function buffer(string $data): \FFI\CData
    {
        $len = strlen($data);
        $buf = self::ffi()->new('uint8_t[' . max($len, 1) . ']');
        if ($len > 0) {
            FFI::memcpy($buf, $data, $len);
        }
        return $buf;
    }

    /**
     * @internal Throw unless $data is exactly $size bytes long.
     */
    public static function checkLength(string $what, string $data, int $size): void
    {
        if (strlen($data) !== $size) {
            throw new PQCException(sprintf('%s must be %d bytes, got %d', $what, $size, strlen($data)),
                self::ERROR_INVALID_ARGUMENT);
        }
    }

    /**
     * @internal Throw PQCException for a non-zero status.
     */
    public static function check(int $rc, string $what): void
    {
        if ($rc !== self::OK) {
            throw new PQCException($what . ' failed: ' . self::statusString($rc), $rc);
        }
    }

    /**
     * Get the library version string.
     */
    public static function version(): string
    {
        return self::ffi()->pqc_version();
    }

    /**
     * List all enabled KEM algorithm names.
     *
     * @return string[]
     */
    public static function kemAlgorithms(): array
    {
        $ffi = self::ffi();
        $count = $ffi->pqc_kem_algorithm_count();
        $algorithms = [];
        for ($i = 0; $i < $count; $i++) {
            $algorithms[] = $ffi->pqc_kem_algorithm_name($i);
        }
        return $algorithms;
    }

    /**
     * List all enabled signature algorithm names.
     *
     * @return string[]
     */
    public static function sigAlgorithms(): array
    {
        $ffi = self::ffi();
        $count = $ffi->pqc_sig_algorithm_count();
        $algorithms = [];
        for ($i = 0; $i < $count; $i++) {
            $algorithms[] = $ffi->pqc_sig_algorithm_name($i);
        }
        return $algorithms;
    }
}
