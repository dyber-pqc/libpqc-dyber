# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Tests for the Perl bindings (run with `make test`).

use strict;
use warnings;
use Test::More;

use_ok('Crypt::PQC::Dyber');

# ---------------------------------------------------------------- init
my $version = Crypt::PQC::Dyber::version();
ok(defined $version && length $version, 'version string is non-empty');
like($version, qr/^\d+\.\d+\.\d+/, "version looks like x.y.z ($version)");
ok(Crypt::PQC::Dyber::_pqc_init(), 'pqc_init succeeds (again)');

# --------------------------------------------------------- enumeration
my @kems = Crypt::PQC::Dyber::kem_algorithms();
my @sigs = Crypt::PQC::Dyber::sig_algorithms();
cmp_ok(scalar @kems, '>', 0, 'KEM algorithms listed');
cmp_ok(scalar @sigs, '>', 0, 'signature algorithms listed');
ok((grep { $_ eq 'ML-KEM-768' } @kems), 'ML-KEM-768 is listed');
ok((grep { $_ eq 'ML-DSA-65' } @sigs), 'ML-DSA-65 is listed');
ok((grep { $_ eq 'LMS-SHA256-H10' } @sigs), 'LMS-SHA256-H10 is listed');
is(Crypt::PQC::Dyber::kem_is_enabled('ML-KEM-768'), 1, 'ML-KEM-768 enabled');
is(Crypt::PQC::Dyber::kem_is_enabled('NOT-A-KEM'), 0, 'unknown KEM not enabled');
ok(length Crypt::PQC::Dyber::status_string(-6), 'status string for -6');

# ------------------------------------------------------------- ML-KEM
{
    my $kem = Crypt::PQC::Dyber::KEM->new('ML-KEM-768');
    is($kem->algorithm, 'ML-KEM-768', 'KEM algorithm name');
    is($kem->public_key_size, 1184, 'ML-KEM-768 public key size');
    is($kem->secret_key_size, 2400, 'ML-KEM-768 secret key size');
    is($kem->ciphertext_size, 1088, 'ML-KEM-768 ciphertext size');
    is($kem->shared_secret_size, 32, 'ML-KEM-768 shared secret size');
    is($kem->security_level, 3, 'ML-KEM-768 security level');

    my ($pk, $sk) = $kem->keygen;
    is(length $pk, 1184, 'public key length');
    is(length $sk, 2400, 'secret key length');

    my ($ct, $ss) = $kem->encaps($pk);
    is(length $ct, 1088, 'ciphertext length');
    is(length $ss, 32, 'shared secret length');
    is($kem->decaps($ct, $sk), $ss, 'decapsulated secret matches');

    # Implicit rejection: a modified ciphertext decapsulates without error
    # to a different, pseudorandom secret.
    my $bad = $ct;
    substr($bad, 0, 1) = chr(ord(substr($bad, 0, 1)) ^ 0x01);
    my $ss_bad = $kem->decaps($bad, $sk);
    is(length $ss_bad, 32, 'tampered ciphertext still decapsulates');
    isnt($ss_bad, $ss, 'tampered ciphertext gives a different secret');

    ok(!eval { $kem->encaps(substr($pk, 0, 100)); 1 }, 'short public key dies');
    like($@, qr/public key must be 1184 bytes/, 'with a length message');
    ok(!eval { $kem->decaps(substr($ct, 0, 10), $sk); 1 }, 'short ciphertext dies');
}

# ------------------------------------------------------------- ML-DSA
{
    my $sig = Crypt::PQC::Dyber::Signature->new('ML-DSA-65');
    is($sig->public_key_size, 1952, 'ML-DSA-65 public key size');
    is($sig->secret_key_size, 4032, 'ML-DSA-65 secret key size');
    is($sig->max_signature_size, 3309, 'ML-DSA-65 signature size');
    is($sig->is_stateful, 0, 'ML-DSA-65 is stateless');

    my $msg = 'libpqc-dyber Perl binding test';
    my ($pk, $sk) = $sig->keygen;
    my $s = $sig->sign($msg, $sk);
    cmp_ok(length $s, '<=', 3309, 'signature fits');
    ok($sig->verify($msg, $s, $pk), 'signature verifies');

    my $tampered = $msg;
    substr($tampered, 0, 1) = chr(ord(substr($tampered, 0, 1)) ^ 0x01);
    ok(!$sig->verify($tampered, $s, $pk), 'tampered message is rejected');

    my $bad_sig = $s;
    substr($bad_sig, 10, 1) = chr(ord(substr($bad_sig, 10, 1)) ^ 0x80);
    ok(!$sig->verify($msg, $bad_sig, $pk), 'tampered signature is rejected');

    my $empty = $sig->sign('', $sk);
    ok($sig->verify('', $empty, $pk), 'empty message signs and verifies');
}

# ---------------------------------------------------------------- LMS
{
    my $lms = Crypt::PQC::Dyber::Signature->new('LMS-SHA256-H10');
    is($lms->is_stateful, 1, 'LMS-SHA256-H10 is stateful');
    my ($pk, $sk) = $lms->keygen;
    my $original = $sk;
    my $msg = 'stateful message';

    ok(!eval { $lms->sign($msg, $sk); 1 }, 'stateless sign refuses LMS');

    my $s1 = $lms->sign_stateful($msg, $sk);
    isnt($sk, $original, 'secret key advanced after the first signature');
    my $after_first = $sk;
    my $s2 = $lms->sign_stateful($msg, $sk);
    isnt($sk, $after_first, 'secret key advanced after the second signature');
    isnt($s1, $s2, 'two signatures differ');
    ok($lms->verify($msg, $s1, $pk), 'first LMS signature verifies');
    ok($lms->verify($msg, $s2, $pk), 'second LMS signature verifies');
    ok(!$lms->verify('other message', $s1, $pk), 'LMS rejects another message');

    ok(!eval { $lms->sign_stateful($msg, $original . 'x'); 1 },
       'wrong-length LMS key dies');
}

# ---------------------------------------------------- unknown algorithm
ok(!eval { Crypt::PQC::Dyber::KEM->new('NOT-A-KEM'); 1 }, 'unknown KEM dies');
like($@, qr/Unsupported KEM algorithm: NOT-A-KEM/, 'with a message');
ok(!eval { Crypt::PQC::Dyber::Signature->new('NOT-A-SIG'); 1 }, 'unknown signature dies');
like($@, qr/Unsupported signature algorithm: NOT-A-SIG/, 'with a message');

done_testing();
