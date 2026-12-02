<?php
/**
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Tests for the PHP FFI bindings (composer test). Needs libpqc installed
 * (or PQC_LIB_PATH) and the FFI extension.
 */

declare(strict_types=1);

namespace Dyber\PQC\Tests;

use Dyber\PQC\KEM;
use Dyber\PQC\PQC;
use Dyber\PQC\PQCException;
use Dyber\PQC\Signature;
use PHPUnit\Framework\TestCase;

final class PQCTest extends TestCase
{
    private const MESSAGE = 'libpqc-dyber PHP binding test';

    private static function flipByte(string $data, int $index, int $mask): string
    {
        $data[$index] = chr(ord($data[$index]) ^ $mask);
        return $data;
    }

    public function testInitAndVersion(): void
    {
        $this->assertSame(PQC::OK, PQC::init());
        $this->assertMatchesRegularExpression('/^\d+\.\d+\.\d+/', PQC::version());
    }

    public function testEnumeration(): void
    {
        $kems = PQC::kemAlgorithms();
        $sigs = PQC::sigAlgorithms();
        $this->assertNotEmpty($kems);
        $this->assertNotEmpty($sigs);
        $this->assertContains('ML-KEM-768', $kems);
        $this->assertContains('ML-DSA-65', $sigs);
        $this->assertContains('LMS-SHA256-H10', $sigs);
        $this->assertTrue(PQC::kemIsEnabled('ML-KEM-768'));
        $this->assertFalse(PQC::kemIsEnabled('NOT-A-KEM'));
        $this->assertTrue(PQC::sigIsEnabled('ML-DSA-65'));
        $this->assertNotSame('', PQC::statusString(PQC::ERROR_VERIFICATION_FAILED));
    }

    public function testMlKem768RoundTrip(): void
    {
        $kem = new KEM('ML-KEM-768');
        $this->assertSame('ML-KEM-768', $kem->algorithm());
        $this->assertSame(1184, $kem->publicKeySize());
        $this->assertSame(2400, $kem->secretKeySize());
        $this->assertSame(1088, $kem->ciphertextSize());
        $this->assertSame(32, $kem->sharedSecretSize());
        $this->assertSame(3, $kem->securityLevel());

        $kp = $kem->keygen();
        $this->assertSame(1184, strlen($kp['publicKey']));
        $this->assertSame(2400, strlen($kp['secretKey']));

        $enc = $kem->encaps($kp['publicKey']);
        $this->assertSame(1088, strlen($enc['ciphertext']));
        $this->assertSame(32, strlen($enc['sharedSecret']));
        $this->assertSame($enc['sharedSecret'], $kem->decaps($enc['ciphertext'], $kp['secretKey']));

        // Implicit rejection: a modified ciphertext decapsulates without
        // error, to a different pseudorandom secret.
        $bad = self::flipByte($enc['ciphertext'], 0, 0x01);
        $ssBad = $kem->decaps($bad, $kp['secretKey']);
        $this->assertSame(32, strlen($ssBad));
        $this->assertNotSame($enc['sharedSecret'], $ssBad);
    }

    public function testKemRejectsWrongLengths(): void
    {
        $kem = new KEM('ML-KEM-768');
        $kp = $kem->keygen();
        try {
            $kem->encaps(substr($kp['publicKey'], 0, 100));
            $this->fail('short public key accepted');
        } catch (PQCException $e) {
            $this->assertSame(PQC::ERROR_INVALID_ARGUMENT, $e->getCode());
        }
        $this->expectException(PQCException::class);
        $kem->decaps('short', $kp['secretKey']);
    }

    public function testMlDsa65SignVerify(): void
    {
        $sig = new Signature('ML-DSA-65');
        $this->assertSame(1952, $sig->publicKeySize());
        $this->assertSame(4032, $sig->secretKeySize());
        $this->assertSame(3309, $sig->maxSignatureSize());
        $this->assertFalse($sig->isStateful());

        $kp = $sig->keygen();
        $s = $sig->sign(self::MESSAGE, $kp['secretKey']);
        $this->assertLessThanOrEqual(3309, strlen($s));
        $this->assertTrue($sig->verify(self::MESSAGE, $s, $kp['publicKey']));

        $this->assertFalse($sig->verify(self::flipByte(self::MESSAGE, 0, 0x01), $s, $kp['publicKey']));
        $this->assertFalse($sig->verify(self::MESSAGE, self::flipByte($s, 10, 0x80), $kp['publicKey']));

        $empty = $sig->sign('', $kp['secretKey']);
        $this->assertTrue($sig->verify('', $empty, $kp['publicKey']));
    }

    public function testLmsStateful(): void
    {
        $sig = new Signature('LMS-SHA256-H10');
        $this->assertTrue($sig->isStateful());
        $kp = $sig->keygen();
        $sk = $kp['secretKey'];

        try {
            $sig->sign(self::MESSAGE, $sk);
            $this->fail('stateless sign accepted a stateful scheme');
        } catch (PQCException $e) {
            $this->assertSame(PQC::ERROR_NOT_SUPPORTED, $e->getCode());
        }

        $s1 = $sig->signStateful(self::MESSAGE, $sk);
        $this->assertNotSame($kp['secretKey'], $sk, 'secret key must advance');
        $afterFirst = $sk;
        $s2 = $sig->signStateful(self::MESSAGE, $sk);
        $this->assertNotSame($afterFirst, $sk);
        $this->assertNotSame($s1, $s2);

        $this->assertTrue($sig->verify(self::MESSAGE, $s1, $kp['publicKey']));
        $this->assertTrue($sig->verify(self::MESSAGE, $s2, $kp['publicKey']));
        $this->assertFalse($sig->verify('other message', $s1, $kp['publicKey']));
    }

    public function testUnknownKemAlgorithm(): void
    {
        $this->expectException(PQCException::class);
        $this->expectExceptionMessage('Unsupported KEM algorithm: NOT-A-KEM');
        new KEM('NOT-A-KEM');
    }

    public function testUnknownSignatureAlgorithm(): void
    {
        $this->expectException(\RuntimeException::class);
        new Signature('NOT-A-SIG');
    }

    public function testFreedContextThrows(): void
    {
        $kem = new KEM('ML-KEM-768');
        $kem->free();
        $kem->free(); // idempotent
        $this->expectException(PQCException::class);
        $kem->keygen();
    }
}
