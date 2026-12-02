// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Command mlkem_go is the Go side of tests/interop/go_mlkem_interop.py:
// a thin command-line wrapper around the standard library's crypto/mlkem
// (Go >= 1.24), which implements ML-KEM-768 and ML-KEM-1024 (not 512).
// Keys and ciphertexts are raw FIPS 203 byte strings; Go stores a
// decapsulation key as its 64-byte seed d || z.
//
//	mlkem_go keygen ALG SEED_OUT PK_OUT
//	mlkem_go pk     ALG SEED_IN  PK_OUT
//	mlkem_go encaps ALG PK_IN    CT_OUT SS_OUT
//	mlkem_go decaps ALG SEED_IN  CT_IN  SS_OUT
//
// Exit 0 on success, 1 if Go rejects an input, 2 on usage or I/O error.
package main

import (
	"crypto/mlkem"
	"fmt"
	"os"
)

type dkey interface {
	Bytes() []byte
	Decapsulate([]byte) ([]byte, error)
	ek() []byte
}

type dk768 struct{ *mlkem.DecapsulationKey768 }
type dk1024 struct{ *mlkem.DecapsulationKey1024 }

func (d dk768) ek() []byte  { return d.EncapsulationKey().Bytes() }
func (d dk1024) ek() []byte { return d.EncapsulationKey().Bytes() }

func newKey(alg string, seed []byte) (dkey, error) {
	switch alg {
	case "ML-KEM-768":
		if seed == nil {
			k, err := mlkem.GenerateKey768()
			return dk768{k}, err
		}
		k, err := mlkem.NewDecapsulationKey768(seed)
		return dk768{k}, err
	case "ML-KEM-1024":
		if seed == nil {
			k, err := mlkem.GenerateKey1024()
			return dk1024{k}, err
		}
		k, err := mlkem.NewDecapsulationKey1024(seed)
		return dk1024{k}, err
	}
	return nil, fmt.Errorf("unsupported algorithm %s", alg)
}

func encaps(alg string, pk []byte) (ss, ct []byte, err error) {
	switch alg {
	case "ML-KEM-768":
		ek, err := mlkem.NewEncapsulationKey768(pk)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ss, ct, nil
	case "ML-KEM-1024":
		ek, err := mlkem.NewEncapsulationKey1024(pk)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ss, ct, nil
	}
	return nil, nil, fmt.Errorf("unsupported algorithm %s", alg)
}

func fail(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(code)
}

func read(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		fail(2, "%v", err)
	}
	return b
}

func write(path string, b []byte) {
	if err := os.WriteFile(path, b, 0o600); err != nil {
		fail(2, "%v", err)
	}
}

func main() {
	a := os.Args
	if len(a) < 5 {
		fail(2, "usage: see source")
	}
	cmd, alg := a[1], a[2]
	switch {
	case cmd == "keygen" && len(a) == 5:
		k, err := newKey(alg, nil)
		if err != nil {
			fail(1, "keygen: %v", err)
		}
		write(a[3], k.Bytes())
		write(a[4], k.ek())
	case cmd == "pk" && len(a) == 5:
		k, err := newKey(alg, read(a[3]))
		if err != nil {
			fail(1, "seed rejected: %v", err)
		}
		write(a[4], k.ek())
	case cmd == "encaps" && len(a) == 6:
		ss, ct, err := encaps(alg, read(a[3]))
		if err != nil {
			fail(1, "encapsulation key rejected: %v", err)
		}
		write(a[4], ct)
		write(a[5], ss)
	case cmd == "decaps" && len(a) == 6:
		k, err := newKey(alg, read(a[3]))
		if err != nil {
			fail(1, "seed rejected: %v", err)
		}
		ss, err := k.Decapsulate(read(a[4]))
		if err != nil {
			fail(1, "ciphertext rejected: %v", err)
		}
		write(a[5], ss)
	default:
		fail(2, "usage: see source")
	}
}
