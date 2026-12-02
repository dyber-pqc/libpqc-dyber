// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Binding smoke tests shared by every language binding: init,
// enumeration, ML-KEM-768 with a tampered ciphertext, ML-DSA-65 with a
// tampered message, LMS-SHA256-H10 stateful signing and the
// unknown-algorithm error path.

package pqc

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func mustInit(t *testing.T) {
	t.Helper()
	if err := Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
}

func statusOf(err error) StatusCode {
	var pe *PQCError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return StatusOK
}

func TestCoreInitVersion(t *testing.T) {
	mustInit(t)
	if err := Init(); err != nil {
		t.Fatalf("second Init: %v", err)
	}
	if v := Version(); strings.Count(v, ".") != 2 {
		t.Fatalf("Version() = %q", v)
	}
}

func TestCoreEnumeration(t *testing.T) {
	mustInit(t)
	has := func(count int, name func(int) string, want string) bool {
		for i := 0; i < count; i++ {
			if name(i) == want {
				return true
			}
		}
		return false
	}
	if !has(KEMAlgorithmCount(), KEMAlgorithmName, "ML-KEM-768") {
		t.Error("ML-KEM-768 not enumerated")
	}
	if !has(SigAlgorithmCount(), SigAlgorithmName, "ML-DSA-65") {
		t.Error("ML-DSA-65 not enumerated")
	}
	if !has(SigAlgorithmCount(), SigAlgorithmName, "LMS-SHA256-H10") {
		t.Error("LMS-SHA256-H10 not enumerated")
	}
}

func TestCoreMLKEM768Tamper(t *testing.T) {
	mustInit(t)
	kem, err := NewKEM("ML-KEM-768")
	if err != nil {
		t.Fatal(err)
	}
	defer kem.Close()
	// FIPS 203, Table 3.
	if kem.PublicKeySize() != 1184 || kem.SecretKeySize() != 2400 ||
		kem.CiphertextSize() != 1088 || kem.SharedSecretSize() != 32 {
		t.Fatalf("sizes %d/%d/%d/%d", kem.PublicKeySize(), kem.SecretKeySize(),
			kem.CiphertextSize(), kem.SharedSecretSize())
	}
	pk, sk, err := kem.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss, err := kem.Encaps(pk)
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := kem.Decaps(ct, sk)
	if err != nil || !bytes.Equal(ss, ss2) {
		t.Fatalf("round trip: err=%v equal=%v", err, bytes.Equal(ss, ss2))
	}
	// Implicit rejection: decapsulation succeeds with a different secret.
	bad := append([]byte(nil), ct...)
	bad[0] ^= 0x01
	ss3, err := kem.Decaps(bad, sk)
	if err != nil {
		t.Fatalf("decaps of tampered ciphertext: %v", err)
	}
	if bytes.Equal(ss, ss3) {
		t.Fatal("tampered ciphertext gave the same shared secret")
	}
}

func TestCoreMLDSA65Tamper(t *testing.T) {
	mustInit(t)
	sig, err := NewSig("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	defer sig.Close()
	if sig.PublicKeySize() != 1952 || sig.SecretKeySize() != 4032 ||
		sig.MaxSignatureSize() != 3309 {
		t.Fatal("unexpected ML-DSA-65 sizes")
	}
	pk, sk, err := sig.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("libpqc binding test")
	s, err := sig.Sign(msg, sk)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(msg, s, pk); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if c := statusOf(sig.Verify([]byte("libpqc binding tesT"), s, pk)); c != StatusVerificationFailed {
		t.Fatalf("tampered message: status %d", c)
	}
	// Empty message and empty signature must not panic.
	s0, err := sig.Sign(nil, sk)
	if err != nil {
		t.Fatalf("sign empty message: %v", err)
	}
	if err := sig.Verify(nil, s0, pk); err != nil {
		t.Fatalf("verify empty message: %v", err)
	}
	if statusOf(sig.Verify(msg, nil, pk)) == StatusOK {
		t.Fatal("empty signature accepted")
	}
}

func TestCoreLMSStateful(t *testing.T) {
	mustInit(t)
	sig, err := NewSig("LMS-SHA256-H10")
	if err != nil {
		t.Fatal(err)
	}
	defer sig.Close()
	if !sig.IsStateful() {
		t.Fatal("LMS should be stateful")
	}
	pk, sk, err := sig.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("stateful message")
	if c := statusOf(func() error { _, e := sig.Sign(msg, sk); return e }()); c != StatusNotSupported {
		t.Fatalf("stateless Sign on LMS: status %d, want NotSupported", c)
	}
	before := append([]byte(nil), sk...)
	s1, err := sig.SignStateful(msg, sk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, sk) {
		t.Fatal("secret key state did not advance")
	}
	mid := append([]byte(nil), sk...)
	s2, err := sig.SignStateful(msg, sk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mid, sk) || bytes.Equal(s1, s2) {
		t.Fatal("second signature reused state")
	}
	for _, s := range [][]byte{s1, s2} {
		if err := sig.Verify(msg, s, pk); err != nil {
			t.Fatalf("LMS verify: %v", err)
		}
	}
	if statusOf(sig.Verify([]byte("other message"), s1, pk)) != StatusVerificationFailed {
		t.Fatal("LMS accepted a signature on another message")
	}
}

func TestCoreUnknownAlgorithm(t *testing.T) {
	mustInit(t)
	if k, err := NewKEM("No-Such-KEM"); err == nil || k != nil || statusOf(err) != StatusNotSupported {
		t.Fatalf("NewKEM unknown: %v", err)
	}
	if s, err := NewSig("No-Such-Signature"); err == nil || s != nil || statusOf(err) != StatusNotSupported {
		t.Fatalf("NewSig unknown: %v", err)
	}
}
