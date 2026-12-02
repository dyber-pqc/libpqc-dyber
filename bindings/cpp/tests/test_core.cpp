/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Binding smoke tests shared by every language binding: init,
 * enumeration, ML-KEM-768 with a tampered ciphertext, ML-DSA-65 with a
 * tampered message, LMS-SHA256-H10 stateful signing and the
 * unknown-algorithm error path. Checks do not depend on NDEBUG.
 */

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <pqc/pqc.hpp>

static int failures = 0;

#define CHECK(cond)                                                       \
    do {                                                                  \
        if (!(cond)) {                                                    \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__,   \
                         __LINE__, #cond);                                \
            ++failures;                                                   \
        }                                                                 \
    } while (0)

template <typename F>
static pqc_status_t status_of(F&& f) {
    try {
        f();
    } catch (const pqc::Error& e) {
        return e.status();
    }
    return PQC_OK;
}

static bool contains(const std::vector<std::string>& v, const char* s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

static pqc::Bytes bytes_of(const char* s) {
    std::string str(s);
    return pqc::Bytes(str.begin(), str.end());
}

static void test_init_and_version() {
    pqc::init();
    pqc::init(); /* idempotent */
    std::string v = pqc::version();
    CHECK(std::count(v.begin(), v.end(), '.') == 2);
}

static void test_enumeration() {
    auto kems = pqc::kem_algorithms();
    auto sigs = pqc::sig_algorithms();
    CHECK(!kems.empty());
    CHECK(!sigs.empty());
    CHECK(contains(kems, "ML-KEM-768"));
    CHECK(contains(sigs, "ML-DSA-65"));
    CHECK(contains(sigs, "LMS-SHA256-H10"));
}

static void test_mlkem768() {
    pqc::KEM kem("ML-KEM-768");
    /* FIPS 203, Table 3. */
    CHECK(kem.public_key_size() == 1184);
    CHECK(kem.secret_key_size() == 2400);
    CHECK(kem.ciphertext_size() == 1088);
    CHECK(kem.shared_secret_size() == 32);

    auto [pk, sk] = kem.keygen();
    auto [ct, ss] = kem.encaps(pk);
    CHECK(kem.decaps(ct, sk) == ss);

    /* Implicit rejection: decapsulation succeeds with a different secret. */
    pqc::Bytes bad = ct;
    bad[0] ^= 0x01;
    CHECK(kem.decaps(bad, sk) != ss);

    /* Wrong-length inputs are refused before reaching C. */
    pqc::Bytes short_ct(ct.begin(), ct.end() - 1);
    CHECK(status_of([&] { kem.decaps(short_ct, sk); }) ==
          PQC_ERROR_INVALID_ARGUMENT);
    pqc::Bytes short_pk(pk.begin(), pk.end() - 1);
    CHECK(status_of([&] { kem.encaps(short_pk); }) ==
          PQC_ERROR_INVALID_ARGUMENT);
}

static void test_mldsa65() {
    pqc::Signature sig("ML-DSA-65");
    CHECK(sig.public_key_size() == 1952);
    CHECK(sig.secret_key_size() == 4032);
    CHECK(sig.max_signature_size() == 3309);

    auto [pk, sk] = sig.keygen();
    auto msg = bytes_of("libpqc binding test");
    auto s = sig.sign(msg, sk);
    CHECK(sig.verify(msg, s, pk));
    CHECK(!sig.verify(bytes_of("libpqc binding tesT"), s, pk));

    /* Empty message and empty signature. */
    pqc::Bytes empty;
    auto s0 = sig.sign(empty, sk);
    CHECK(sig.verify(empty, s0, pk));
    CHECK(!sig.verify(msg, empty, pk));
}

static void test_lms_stateful() {
    pqc::Signature sig("LMS-SHA256-H10");
    CHECK(sig.is_stateful());
    auto [pk, sk] = sig.keygen();
    auto msg = bytes_of("stateful message");

    /* The stateless entry point refuses a stateful scheme. */
    CHECK(status_of([&] { sig.sign(msg, sk); }) == PQC_ERROR_NOT_SUPPORTED);

    pqc::Bytes before = sk;
    auto s1 = sig.sign_stateful(msg, sk);
    CHECK(sk != before);
    pqc::Bytes mid = sk;
    auto s2 = sig.sign_stateful(msg, sk);
    CHECK(sk != mid);
    CHECK(s1 != s2);
    CHECK(sig.verify(msg, s1, pk));
    CHECK(sig.verify(msg, s2, pk));
    CHECK(!sig.verify(bytes_of("other message"), s1, pk));
}

static void test_unknown_algorithm() {
    CHECK(status_of([] { pqc::KEM k("No-Such-KEM"); }) ==
          PQC_ERROR_NOT_SUPPORTED);
    CHECK(status_of([] { pqc::Signature s("No-Such-Signature"); }) ==
          PQC_ERROR_NOT_SUPPORTED);
}

int main() {
    test_init_and_version();
    test_enumeration();
    test_mlkem768();
    test_mldsa65();
    test_lms_stateful();
    test_unknown_algorithm();
    if (failures) {
        std::fprintf(stderr, "%d check(s) failed\n", failures);
        return EXIT_FAILURE;
    }
    std::printf("test_core_cpp: all checks passed\n");
    return EXIT_SUCCESS;
}
