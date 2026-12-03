# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Tests for the R bindings (R CMD check, or testthat::test_dir after
# R CMD INSTALL). Needs libpqc installed.

flip_byte <- function(x, i, mask) {
  x[i] <- as.raw(bitwXor(as.integer(x[i]), mask))
  x
}

message_raw <- charToRaw("libpqc-dyber R binding test")

test_that("library initializes and reports its version", {
  expect_equal(pqc_init(), 0L)
  expect_match(pqc_version(), "^[0-9]+\\.[0-9]+\\.[0-9]+")
  expect_true(nchar(pqc_status_string(-6L)) > 0)
})

test_that("algorithms are enumerated", {
  kems <- pqc_kem_algorithms()
  sigs <- pqc_sig_algorithms()
  expect_true(length(kems) > 0)
  expect_true(length(sigs) > 0)
  expect_true("ML-KEM-768" %in% kems)
  expect_true("ML-DSA-65" %in% sigs)
  expect_true("LMS-SHA256-H10" %in% sigs)
  expect_true(pqc_kem_is_enabled("ML-KEM-768"))
  expect_false(pqc_kem_is_enabled("NOT-A-KEM"))
  expect_true(pqc_sig_is_enabled("ML-DSA-65"))
})

test_that("ML-KEM-768 round trip, and a tampered ciphertext gives another secret", {
  kem <- kem_new("ML-KEM-768")
  info <- kem_info(kem)
  expect_equal(info$algorithm, "ML-KEM-768")
  expect_equal(info$public_key_size, 1184L)
  expect_equal(info$secret_key_size, 2400L)
  expect_equal(info$ciphertext_size, 1088L)
  expect_equal(info$shared_secret_size, 32L)
  expect_equal(info$security_level, 3L)

  kp <- kem_keygen(kem)
  expect_length(kp$public_key, 1184)
  expect_length(kp$secret_key, 2400)

  enc <- kem_encaps(kem, kp$public_key)
  expect_length(enc$ciphertext, 1088)
  expect_length(enc$shared_secret, 32)
  expect_identical(kem_decaps(kem, enc$ciphertext, kp$secret_key), enc$shared_secret)

  # Implicit rejection: decapsulation succeeds with a pseudorandom secret.
  bad <- flip_byte(enc$ciphertext, 1, 1L)
  ss_bad <- kem_decaps(kem, bad, kp$secret_key)
  expect_length(ss_bad, 32)
  expect_false(identical(ss_bad, enc$shared_secret))
})

test_that("KEM inputs of the wrong length or type are rejected", {
  kem <- kem_new("ML-KEM-768")
  kp <- kem_keygen(kem)
  expect_error(kem_encaps(kem, kp$public_key[1:100]), "public_key must be 1184 bytes")
  expect_error(kem_encaps(kem, "not raw"), "must be a raw vector")
  enc <- kem_encaps(kem, kp$public_key)
  expect_error(kem_decaps(kem, enc$ciphertext[1:10], kp$secret_key), "ciphertext")
  expect_error(kem_keygen(sig_new("ML-DSA-65")), "not a KEM context")
})

test_that("ML-DSA-65 signs and verifies, and rejects a tampered message", {
  sig <- sig_new("ML-DSA-65")
  info <- sig_info(sig)
  expect_equal(info$public_key_size, 1952L)
  expect_equal(info$secret_key_size, 4032L)
  expect_equal(info$max_signature_size, 3309L)
  expect_false(info$stateful)

  kp <- sig_keygen(sig)
  s <- sig_sign(sig, message_raw, kp$secret_key)
  expect_true(length(s) <= 3309)
  expect_true(sig_verify(sig, message_raw, s, kp$public_key))
  expect_false(sig_verify(sig, flip_byte(message_raw, 1, 1L), s, kp$public_key))
  expect_false(sig_verify(sig, message_raw, flip_byte(s, 11, 0x80L), kp$public_key))

  empty <- sig_sign(sig, raw(0), kp$secret_key)
  expect_true(sig_verify(sig, raw(0), empty, kp$public_key))
})

test_that("LMS-SHA256-H10 signs statefully twice", {
  sig <- sig_new("LMS-SHA256-H10")
  expect_true(sig_info(sig)$stateful)
  kp <- sig_keygen(sig)

  # The stateless entry point refuses a stateful scheme.
  expect_error(sig_sign(sig, message_raw, kp$secret_key), "Signature sign failed")

  r1 <- sig_sign_stateful(sig, message_raw, kp$secret_key)
  expect_false(identical(r1$secret_key, kp$secret_key))
  r2 <- sig_sign_stateful(sig, message_raw, r1$secret_key)
  expect_false(identical(r2$secret_key, r1$secret_key))
  expect_false(identical(r1$signature, r2$signature))

  expect_true(sig_verify(sig, message_raw, r1$signature, kp$public_key))
  expect_true(sig_verify(sig, message_raw, r2$signature, kp$public_key))
  expect_false(sig_verify(sig, charToRaw("other message"), r1$signature, kp$public_key))
})

test_that("unknown algorithm names raise errors", {
  expect_error(kem_new("NOT-A-KEM"), "Unsupported KEM algorithm: NOT-A-KEM")
  expect_error(sig_new("NOT-A-SIG"), "Unsupported signature algorithm: NOT-A-SIG")
})
