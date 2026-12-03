# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# R wrapper functions for libpqc. Every failure (an unknown or disabled
# algorithm, an input of the wrong length or type, a non-zero status from
# the C library) is signalled with stop(); catch it with tryCatch().

#' Initialize the library (done automatically when the package loads).
#' @return The pqc_init() status: 0 on success.
#' @export
pqc_init <- function() {
  .Call(C_pqc_init)
}

#' Get the library version string.
#' @return A character string.
#' @export
pqc_version <- function() {
  .Call(C_pqc_version)
}

#' Text for a libpqc status code.
#' @param status Integer status code (0 = OK, negative = error).
#' @return A character string.
#' @export
pqc_status_string <- function(status) {
  .Call(C_pqc_status_string, as.integer(status))
}

#' List all available KEM algorithm names.
#' @return A character vector of algorithm names.
#' @export
pqc_kem_algorithms <- function() {
  .Call(C_pqc_kem_algorithms)
}

#' List all available signature algorithm names.
#' @return A character vector of algorithm names.
#' @export
pqc_sig_algorithms <- function() {
  .Call(C_pqc_sig_algorithms)
}

#' Is a KEM algorithm available?
#' @param algorithm Character string.
#' @return Logical.
#' @export
pqc_kem_is_enabled <- function(algorithm) {
  stopifnot(is.character(algorithm), length(algorithm) == 1)
  .Call(C_pqc_kem_is_enabled, algorithm)
}

#' Is a signature algorithm available?
#' @param algorithm Character string.
#' @return Logical.
#' @export
pqc_sig_is_enabled <- function(algorithm) {
  stopifnot(is.character(algorithm), length(algorithm) == 1)
  .Call(C_pqc_sig_is_enabled, algorithm)
}

#' Create a new KEM context.
#' @param algorithm Character string, e.g. "ML-KEM-768".
#' @return An external pointer representing the KEM context.
#' @export
kem_new <- function(algorithm) {
  stopifnot(is.character(algorithm), length(algorithm) == 1)
  .Call(C_kem_new, algorithm)
}

#' Properties of a KEM context.
#' @param kem External pointer from \code{kem_new}.
#' @return A list: algorithm, public_key_size, secret_key_size,
#'   ciphertext_size, shared_secret_size, security_level.
#' @export
kem_info <- function(kem) {
  .Call(C_kem_info, kem)
}

#' Generate a KEM keypair.
#' @param kem External pointer from \code{kem_new}.
#' @return A list with components \code{public_key} and \code{secret_key} (raw vectors).
#' @export
kem_keygen <- function(kem) {
  .Call(C_kem_keygen, kem)
}

#' KEM encapsulation.
#' @param kem External pointer from \code{kem_new}.
#' @param public_key Raw vector (public key).
#' @return A list with components \code{ciphertext} and \code{shared_secret} (raw vectors).
#' @export
kem_encaps <- function(kem, public_key) {
  .Call(C_kem_encaps, kem, public_key)
}

#' KEM decapsulation.
#' @param kem External pointer from \code{kem_new}.
#' @param ciphertext Raw vector.
#' @param secret_key Raw vector.
#' @return A raw vector containing the shared secret.
#' @export
kem_decaps <- function(kem, ciphertext, secret_key) {
  .Call(C_kem_decaps, kem, ciphertext, secret_key)
}

#' Create a new signature context.
#' @param algorithm Character string, e.g. "ML-DSA-65".
#' @return An external pointer representing the signature context.
#' @export
sig_new <- function(algorithm) {
  stopifnot(is.character(algorithm), length(algorithm) == 1)
  .Call(C_sig_new, algorithm)
}

#' Properties of a signature context.
#' @param sig External pointer from \code{sig_new}.
#' @return A list: algorithm, public_key_size, secret_key_size,
#'   max_signature_size, security_level, stateful.
#' @export
sig_info <- function(sig) {
  .Call(C_sig_info, sig)
}

#' Generate a signature keypair.
#' @param sig External pointer from \code{sig_new}.
#' @return A list with components \code{public_key} and \code{secret_key} (raw vectors).
#' @export
sig_keygen <- function(sig) {
  .Call(C_sig_keygen, sig)
}

#' Sign a message (stateless schemes; stateful ones use \code{sig_sign_stateful}).
#' @param sig External pointer from \code{sig_new}.
#' @param message Raw vector (the message to sign).
#' @param secret_key Raw vector (the signer's secret key).
#' @return A raw vector containing the signature.
#' @export
sig_sign <- function(sig, message, secret_key) {
  .Call(C_sig_sign, sig, message, secret_key)
}

#' Sign a message with a stateful scheme (LMS, XMSS).
#'
#' Every signature consumes a one-time key, so the secret key changes with
#' each call. R values cannot be modified in place: the advanced key is
#' returned and must replace the old one (and be stored) before the
#' signature is released. Signing twice with the same key state breaks the
#' scheme's security.
#' @param sig External pointer from \code{sig_new}.
#' @param message Raw vector.
#' @param secret_key Raw vector (the current key state).
#' @return A list with components \code{signature} and \code{secret_key}
#'   (the advanced key state), both raw vectors.
#' @export
sig_sign_stateful <- function(sig, message, secret_key) {
  .Call(C_sig_sign_stateful, sig, message, secret_key)
}

#' Verify a signature.
#' @param sig External pointer from \code{sig_new}.
#' @param message Raw vector.
#' @param signature Raw vector.
#' @param public_key Raw vector.
#' @return Logical: TRUE if valid, FALSE otherwise.
#' @export
sig_verify <- function(sig, message, signature, public_key) {
  .Call(C_sig_verify, sig, message, signature, public_key)
}
