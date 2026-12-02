<?php
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * KEM (Key Encapsulation Mechanism) class.
 */

declare(strict_types=1);

namespace Dyber\PQC;

final class KEM
{
    /** @var \FFI\CData|null */
    private $handle = null;
    private string $algorithm;

    /**
     * Create a KEM context for the specified algorithm.
     *
     * @param string $algorithm Algorithm name, e.g. "ML-KEM-768"
     * @throws PQCException if the algorithm is not supported
     */
    public function __construct(string $algorithm)
    {
        $this->algorithm = $algorithm;
        $handle = PQC::ffi()->pqc_kem_new($algorithm);
        if ($handle === null || \FFI::isNull($handle)) {
            throw new PQCException("Unsupported KEM algorithm: {$algorithm}", PQC::ERROR_NOT_SUPPORTED);
        }
        $this->handle = $handle;
    }

    public function __destruct()
    {
        $this->free();
    }

    /**
     * Release the native context now instead of at destruction.
     */
    public function free(): void
    {
        if ($this->handle !== null) {
            PQC::ffi()->pqc_kem_free($this->handle);
            $this->handle = null;
        }
    }

    /** @return \FFI\CData */
    private function handle()
    {
        if ($this->handle === null) {
            throw new PQCException('KEM context has been freed', PQC::ERROR_INVALID_ARGUMENT);
        }
        return $this->handle;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    public function publicKeySize(): int
    {
        return PQC::ffi()->pqc_kem_public_key_size($this->handle());
    }

    public function secretKeySize(): int
    {
        return PQC::ffi()->pqc_kem_secret_key_size($this->handle());
    }

    public function ciphertextSize(): int
    {
        return PQC::ffi()->pqc_kem_ciphertext_size($this->handle());
    }

    public function sharedSecretSize(): int
    {
        return PQC::ffi()->pqc_kem_shared_secret_size($this->handle());
    }

    public function securityLevel(): int
    {
        return PQC::ffi()->pqc_kem_security_level($this->handle());
    }

    /**
     * Generate a keypair.
     *
     * @return array{publicKey: string, secretKey: string}
     */
    public function keygen(): array
    {
        $ffi = PQC::ffi();
        $pkSize = $this->publicKeySize();
        $skSize = $this->secretKeySize();

        $pk = $ffi->new("uint8_t[{$pkSize}]");
        $sk = $ffi->new("uint8_t[{$skSize}]");

        PQC::check($ffi->pqc_kem_keygen($this->handle(), $pk, $sk), 'KEM keygen');

        return [
            'publicKey' => \FFI::string($pk, $pkSize),
            'secretKey' => \FFI::string($sk, $skSize),
        ];
    }

    /**
     * Encapsulate: generate shared secret and ciphertext from a public key.
     *
     * @return array{ciphertext: string, sharedSecret: string}
     */
    public function encaps(string $publicKey): array
    {
        $ffi = PQC::ffi();
        $ctSize = $this->ciphertextSize();
        $ssSize = $this->sharedSecretSize();
        PQC::checkLength('public key', $publicKey, $this->publicKeySize());

        $ct = $ffi->new("uint8_t[{$ctSize}]");
        $ss = $ffi->new("uint8_t[{$ssSize}]");

        PQC::check($ffi->pqc_kem_encaps($this->handle(), $ct, $ss, PQC::buffer($publicKey)), 'KEM encaps');

        return [
            'ciphertext' => \FFI::string($ct, $ctSize),
            'sharedSecret' => \FFI::string($ss, $ssSize),
        ];
    }

    /**
     * Decapsulate: recover shared secret from ciphertext using secret key.
     *
     * @return string The shared secret
     */
    public function decaps(string $ciphertext, string $secretKey): string
    {
        $ffi = PQC::ffi();
        $ssSize = $this->sharedSecretSize();
        PQC::checkLength('ciphertext', $ciphertext, $this->ciphertextSize());
        PQC::checkLength('secret key', $secretKey, $this->secretKeySize());

        $ss = $ffi->new("uint8_t[{$ssSize}]");

        PQC::check($ffi->pqc_kem_decaps($this->handle(), $ss, PQC::buffer($ciphertext),
            PQC::buffer($secretKey)), 'KEM decaps');

        return \FFI::string($ss, $ssSize);
    }
}
