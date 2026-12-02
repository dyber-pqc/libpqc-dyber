<?php
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Signature class.
 */

declare(strict_types=1);

namespace Dyber\PQC;

final class Signature
{
    /** @var \FFI\CData|null */
    private $handle = null;
    private string $algorithm;

    /**
     * Create a Signature context for the specified algorithm.
     *
     * @param string $algorithm Algorithm name, e.g. "ML-DSA-65"
     * @throws PQCException if the algorithm is not supported
     */
    public function __construct(string $algorithm)
    {
        $this->algorithm = $algorithm;
        $handle = PQC::ffi()->pqc_sig_new($algorithm);
        if ($handle === null || \FFI::isNull($handle)) {
            throw new PQCException("Unsupported signature algorithm: {$algorithm}", PQC::ERROR_NOT_SUPPORTED);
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
            PQC::ffi()->pqc_sig_free($this->handle);
            $this->handle = null;
        }
    }

    /** @return \FFI\CData */
    private function handle()
    {
        if ($this->handle === null) {
            throw new PQCException('Signature context has been freed', PQC::ERROR_INVALID_ARGUMENT);
        }
        return $this->handle;
    }

    public function algorithm(): string
    {
        return $this->algorithm;
    }

    public function publicKeySize(): int
    {
        return PQC::ffi()->pqc_sig_public_key_size($this->handle());
    }

    public function secretKeySize(): int
    {
        return PQC::ffi()->pqc_sig_secret_key_size($this->handle());
    }

    public function maxSignatureSize(): int
    {
        return PQC::ffi()->pqc_sig_max_signature_size($this->handle());
    }

    public function securityLevel(): int
    {
        return PQC::ffi()->pqc_sig_security_level($this->handle());
    }

    /**
     * True for stateful schemes (LMS, XMSS), which sign with signStateful().
     */
    public function isStateful(): bool
    {
        return PQC::ffi()->pqc_sig_is_stateful($this->handle()) !== 0;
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

        PQC::check($ffi->pqc_sig_keygen($this->handle(), $pk, $sk), 'Signature keygen');

        return [
            'publicKey' => \FFI::string($pk, $pkSize),
            'secretKey' => \FFI::string($sk, $skSize),
        ];
    }

    /**
     * Sign a message (stateless schemes). Stateful schemes (LMS, XMSS)
     * must use signStateful(); calling this on one throws.
     *
     * @return string The signature
     */
    public function sign(string $message, string $secretKey): string
    {
        $ffi = PQC::ffi();
        PQC::checkLength('secret key', $secretKey, $this->secretKeySize());
        $maxSigSize = $this->maxSignatureSize();

        $sigBuf = $ffi->new("uint8_t[{$maxSigSize}]");
        $sigLen = $ffi->new('size_t');
        $sigLen->cdata = $maxSigSize;

        $rc = $ffi->pqc_sig_sign($this->handle(), $sigBuf, \FFI::addr($sigLen),
            PQC::buffer($message), strlen($message), PQC::buffer($secretKey));
        PQC::check($rc, 'Signature sign');

        return \FFI::string($sigBuf, $sigLen->cdata);
    }

    /**
     * Sign a message with a stateful scheme (LMS, XMSS).
     *
     * Every signature consumes a one-time key, so $secretKey is replaced
     * with the advanced key (by reference), even if signing fails. Store
     * it before releasing the signature: reusing a key state breaks the
     * scheme's security.
     *
     * @param string $secretKey updated in place
     * @return string The signature
     * @throws PQCException with code PQC::ERROR_STATE_EXHAUSTED once every one-time key is used
     */
    public function signStateful(string $message, string &$secretKey): string
    {
        $ffi = PQC::ffi();
        $skSize = $this->secretKeySize();
        PQC::checkLength('secret key', $secretKey, $skSize);
        $maxSigSize = $this->maxSignatureSize();

        $sigBuf = $ffi->new("uint8_t[{$maxSigSize}]");
        $sigLen = $ffi->new('size_t');
        $sigLen->cdata = $maxSigSize;
        $skBuf = PQC::buffer($secretKey);

        $rc = $ffi->pqc_sig_sign_stateful($this->handle(), $sigBuf, \FFI::addr($sigLen),
            PQC::buffer($message), strlen($message), $skBuf);
        $secretKey = \FFI::string($skBuf, $skSize);
        \FFI::memset($skBuf, 0, $skSize);
        PQC::check($rc, 'Stateful sign');

        return \FFI::string($sigBuf, $sigLen->cdata);
    }

    /**
     * Verify a signature.
     *
     * @return bool True if valid
     */
    public function verify(string $message, string $signature, string $publicKey): bool
    {
        $ffi = PQC::ffi();
        PQC::checkLength('public key', $publicKey, $this->publicKeySize());

        $rc = $ffi->pqc_sig_verify($this->handle(), PQC::buffer($message), strlen($message),
            PQC::buffer($signature), strlen($signature), PQC::buffer($publicKey));
        return $rc === PQC::OK;
    }
}
