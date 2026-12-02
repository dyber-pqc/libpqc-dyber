// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Binding smoke tests shared by every language binding: init,
// enumeration, ML-KEM-768 with a tampered ciphertext, ML-DSA-65 with a
// tampered message, LMS-SHA256-H10 stateful signing and the
// unknown-algorithm error path.

use pqc_dyber::{init, Error, Kem, Sig};

fn setup() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        init().expect("pqc_init failed");
    });
}

#[test]
fn init_and_version() {
    setup();
    init().expect("pqc_init is idempotent");
    let v = pqc_dyber::version();
    assert!(!v.is_empty());
    assert_eq!(v.split('.').count(), 3, "version {v}");
}

#[test]
fn enumeration() {
    setup();
    let kems: Vec<&str> = (0..pqc_dyber::kem_algorithm_count())
        .map(|i| pqc_dyber::kem_algorithm_name(i).expect("KEM name"))
        .collect();
    let sigs: Vec<&str> = (0..pqc_dyber::sig_algorithm_count())
        .map(|i| pqc_dyber::sig_algorithm_name(i).expect("signature name"))
        .collect();
    assert!(kems.contains(&"ML-KEM-768"));
    assert!(sigs.contains(&"ML-DSA-65"));
    assert!(sigs.contains(&"LMS-SHA256-H10"));
}

#[test]
fn mlkem768_round_trip_and_tamper() {
    setup();
    let kem = Kem::new("ML-KEM-768").unwrap();
    // FIPS 203, Table 3.
    assert_eq!(kem.public_key_size(), 1184);
    assert_eq!(kem.secret_key_size(), 2400);
    assert_eq!(kem.ciphertext_size(), 1088);
    assert_eq!(kem.shared_secret_size(), 32);

    let (pk, sk) = kem.keygen().unwrap();
    let (ct, ss) = kem.encaps(&pk).unwrap();
    assert_eq!(kem.decaps(&ct, &sk).unwrap(), ss);

    // Implicit rejection: decapsulation succeeds with a different secret.
    let mut bad = ct.clone();
    bad[0] ^= 0x01;
    assert_ne!(kem.decaps(&bad, &sk).unwrap(), ss);
}

#[test]
fn mldsa65_tampered_message() {
    setup();
    let sig = Sig::new("ML-DSA-65").unwrap();
    assert_eq!(sig.public_key_size(), 1952);
    assert_eq!(sig.secret_key_size(), 4032);
    assert_eq!(sig.max_signature_size(), 3309);
    let (pk, sk) = sig.keygen().unwrap();
    let msg = b"libpqc binding test";
    let s = sig.sign(msg, &sk).unwrap();
    sig.verify(msg, &s, &pk).expect("valid signature");
    assert_eq!(
        sig.verify(b"libpqc binding tesT", &s, &pk),
        Err(Error::VerificationFailed)
    );
}

#[test]
fn lms_sha256_h10_stateful() {
    setup();
    let sig = Sig::new("LMS-SHA256-H10").unwrap();
    assert!(sig.is_stateful());
    let (pk, mut sk) = sig.keygen().unwrap();
    let msg = b"stateful message";

    // The stateless entry point refuses a stateful scheme.
    assert_eq!(sig.sign(msg, &sk), Err(Error::NotSupported));

    let before = sk.clone();
    let s1 = sig.sign_stateful(msg, &mut sk).unwrap();
    assert_ne!(sk, before, "secret key state must advance");
    let mid = sk.clone();
    let s2 = sig.sign_stateful(msg, &mut sk).unwrap();
    assert_ne!(sk, mid);
    assert_ne!(s1, s2);
    sig.verify(msg, &s1, &pk).unwrap();
    sig.verify(msg, &s2, &pk).unwrap();
    assert_eq!(
        sig.verify(b"other message", &s1, &pk),
        Err(Error::VerificationFailed)
    );
}

#[test]
fn unknown_algorithm() {
    setup();
    assert_eq!(Kem::new("No-Such-KEM").err(), Some(Error::NotSupported));
    assert_eq!(Sig::new("No-Such-Signature").err(), Some(Error::NotSupported));
}
