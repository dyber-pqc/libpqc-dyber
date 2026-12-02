# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Binding smoke tests shared by every language binding: init, enumeration,
ML-KEM-768 with a tampered ciphertext, ML-DSA-65 with a tampered message,
LMS-SHA256-H10 stateful signing and the unknown-algorithm error path."""

import pytest

from pqc_dyber import (
    KEM,
    AlgorithmNotSupportedError,
    PQCError,
    Signature,
    init,
    kem_algorithms,
    sig_algorithms,
    version,
)


def test_init_and_version():
    init()  # idempotent; must not raise
    v = version()
    assert isinstance(v, str) and v
    assert v.count(".") == 2


def test_enumeration():
    kems = kem_algorithms()
    sigs = sig_algorithms()
    assert len(kems) > 0 and len(sigs) > 0
    assert "ML-KEM-768" in kems
    assert "ML-DSA-65" in sigs
    assert "LMS-SHA256-H10" in sigs
    assert len(set(kems)) == len(kems)
    assert len(set(sigs)) == len(sigs)


def test_mlkem768_sizes_and_tamper():
    kem = KEM("ML-KEM-768")
    # FIPS 203, Table 3 (ML-KEM-768).
    assert kem.public_key_size == 1184
    assert kem.secret_key_size == 2400
    assert kem.ciphertext_size == 1088
    assert kem.shared_secret_size == 32

    pk, sk = kem.keygen()
    ct, ss = kem.encaps(pk)
    assert kem.decaps(ct, sk) == ss

    # Implicit rejection: decapsulation still succeeds but yields a
    # different (pseudo-random) secret.
    bad = bytearray(ct)
    bad[0] ^= 0x01
    assert kem.decaps(bytes(bad), sk) != ss


def test_mldsa65_tampered_message():
    sig = Signature("ML-DSA-65")
    assert sig.public_key_size == 1952
    assert sig.secret_key_size == 4032
    assert sig.max_signature_size == 3309
    pk, sk = sig.keygen()
    msg = b"libpqc binding test"
    s = sig.sign(msg, sk)
    assert sig.verify(msg, s, pk) is True
    assert sig.verify(b"libpqc binding tesT", s, pk) is False


def test_lms_sha256_h10_stateful():
    sig = Signature("LMS-SHA256-H10")
    assert sig.is_stateful is True
    pk, sk_bytes = sig.keygen()
    sk = bytearray(sk_bytes)
    msg = b"stateful message"

    # The stateless entry point refuses a stateful scheme.
    with pytest.raises(PQCError):
        sig.sign(msg, bytes(sk))

    before = bytes(sk)
    s1 = sig.sign_stateful(msg, sk)
    assert bytes(sk) != before, "secret key state must advance"
    mid = bytes(sk)
    s2 = sig.sign_stateful(msg, sk)
    assert bytes(sk) != mid
    assert s1 != s2
    assert sig.verify(msg, s1, pk) is True
    assert sig.verify(msg, s2, pk) is True
    assert sig.verify(b"other message", s1, pk) is False


def test_unknown_algorithm():
    with pytest.raises(AlgorithmNotSupportedError):
        KEM("No-Such-KEM")
    with pytest.raises(AlgorithmNotSupportedError):
        Signature("No-Such-Signature")
