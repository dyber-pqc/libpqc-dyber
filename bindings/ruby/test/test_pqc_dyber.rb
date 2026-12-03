# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Tests for the Ruby bindings. Needs libpqc installed (or PQC_LIB_PATH).

require 'minitest/autorun'
require 'pqc_dyber'

class TestLibrary < Minitest::Test
  def test_init_and_version
    assert_equal PqcDyber::OK, PqcDyber.pqc_init
    refute_empty PqcDyber.version
    assert_match(/\A\d+\.\d+\.\d+/, PqcDyber.version)
  end

  def test_enumeration
    kems = PqcDyber.kem_algorithms
    sigs = PqcDyber.sig_algorithms
    assert_equal PqcDyber.pqc_kem_algorithm_count, kems.size
    assert_equal PqcDyber.pqc_sig_algorithm_count, sigs.size
    assert_includes kems, 'ML-KEM-768'
    assert_includes sigs, 'ML-DSA-65'
    assert_includes sigs, 'LMS-SHA256-H10'
    kems.each { |name| assert_equal 1, PqcDyber.pqc_kem_is_enabled(name) }
    assert_equal 0, PqcDyber.pqc_kem_is_enabled('NOT-A-KEM')
  end

  def test_status_string
    refute_empty PqcDyber.pqc_status_string(PqcDyber::ERROR_VERIFICATION_FAILED)
  end
end

class TestKEM < Minitest::Test
  def setup
    @kem = PqcDyber::KEM.new('ML-KEM-768')
  end

  def test_sizes
    assert_equal 'ML-KEM-768', @kem.algorithm
    assert_equal 1184, @kem.public_key_size
    assert_equal 2400, @kem.secret_key_size
    assert_equal 1088, @kem.ciphertext_size
    assert_equal 32, @kem.shared_secret_size
    assert_equal 3, @kem.security_level
  end

  def test_round_trip
    kp = @kem.keygen
    assert_equal 1184, kp[:public_key].bytesize
    assert_equal 2400, kp[:secret_key].bytesize
    enc = @kem.encaps(kp[:public_key])
    assert_equal 1088, enc[:ciphertext].bytesize
    assert_equal 32, enc[:shared_secret].bytesize
    assert_equal enc[:shared_secret], @kem.decaps(enc[:ciphertext], kp[:secret_key])
  end

  def test_tampered_ciphertext_gives_different_secret
    kp = @kem.keygen
    enc = @kem.encaps(kp[:public_key])
    bad = enc[:ciphertext].dup
    bad.setbyte(0, bad.getbyte(0) ^ 0x01)
    # ML-KEM uses implicit rejection: decaps succeeds with a pseudorandom key.
    ss = @kem.decaps(bad, kp[:secret_key])
    assert_equal 32, ss.bytesize
    refute_equal enc[:shared_secret], ss
  end

  def test_wrong_length_inputs_raise
    kp = @kem.keygen
    assert_raises(PqcDyber::Error) { @kem.encaps(kp[:public_key][0, 100]) }
    enc = @kem.encaps(kp[:public_key])
    assert_raises(PqcDyber::Error) { @kem.decaps(enc[:ciphertext][0, 10], kp[:secret_key]) }
  end

  def test_unknown_algorithm
    err = assert_raises(PqcDyber::Error) { PqcDyber::KEM.new('NOT-A-KEM') }
    assert_match(/NOT-A-KEM/, err.message)
    assert_kind_of RuntimeError, err
  end
end

class TestSignature < Minitest::Test
  MESSAGE = 'libpqc-dyber Ruby binding test'.b.freeze

  def test_ml_dsa_65_sign_verify
    sig = PqcDyber::Signature.new('ML-DSA-65')
    assert_equal 1952, sig.public_key_size
    assert_equal 4032, sig.secret_key_size
    assert_equal 3309, sig.max_signature_size
    refute sig.stateful?

    kp = sig.keygen
    signature = sig.sign(MESSAGE, kp[:secret_key])
    assert_operator signature.bytesize, :<=, sig.max_signature_size
    assert sig.verify(MESSAGE, signature, kp[:public_key])

    tampered = MESSAGE.dup
    tampered.setbyte(0, tampered.getbyte(0) ^ 0x01)
    refute sig.verify(tampered, signature, kp[:public_key])

    bad_sig = signature.dup
    bad_sig.setbyte(10, bad_sig.getbyte(10) ^ 0x80)
    refute sig.verify(MESSAGE, bad_sig, kp[:public_key])
  end

  def test_empty_message
    sig = PqcDyber::Signature.new('ML-DSA-65')
    kp = sig.keygen
    signature = sig.sign('', kp[:secret_key])
    assert sig.verify('', signature, kp[:public_key])
  end

  def test_lms_stateful
    sig = PqcDyber::Signature.new('LMS-SHA256-H10')
    assert sig.stateful?
    kp = sig.keygen
    sk = kp[:secret_key].dup
    original = sk.dup

    # The stateless entry point refuses a stateful scheme.
    assert_raises(PqcDyber::Error) { sig.sign(MESSAGE, sk) }

    s1 = sig.sign_stateful(MESSAGE, sk)
    refute_equal original, sk, 'secret key must advance after signing'
    after_first = sk.dup
    s2 = sig.sign_stateful(MESSAGE, sk)
    refute_equal after_first, sk
    refute_equal s1, s2

    assert sig.verify(MESSAGE, s1, kp[:public_key])
    assert sig.verify(MESSAGE, s2, kp[:public_key])
    refute sig.verify('other message', s1, kp[:public_key])

    assert_raises(FrozenError) { sig.sign_stateful(MESSAGE, sk.dup.freeze) }
  end

  def test_unknown_algorithm
    assert_raises(PqcDyber::Error) { PqcDyber::Signature.new('NOT-A-SIG') }
  end
end
