/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * R .Call interface for libpqc.
 */

#include <R.h>
#include <Rinternals.h>
#include <stdlib.h>
#include <string.h>
#include <pqc/pqc.h>

/* -------------------------------------------------------------------------- */
/* Helpers                                                                     */
/* -------------------------------------------------------------------------- */

static void kem_finalizer(SEXP ptr) {
    PQC_KEM *kem = (PQC_KEM *)R_ExternalPtrAddr(ptr);
    if (kem) {
        pqc_kem_free(kem);
        R_ClearExternalPtr(ptr);
    }
}

static void sig_finalizer(SEXP ptr) {
    PQC_SIG *sig = (PQC_SIG *)R_ExternalPtrAddr(ptr);
    if (sig) {
        pqc_sig_free(sig);
        R_ClearExternalPtr(ptr);
    }
}

static PQC_KEM *get_kem(SEXP ptr) {
    PQC_KEM *kem;
    if (TYPEOF(ptr) != EXTPTRSXP || R_ExternalPtrTag(ptr) != Rf_install("pqc_kem"))
        Rf_error("not a KEM context (use kem_new())");
    kem = (PQC_KEM *)R_ExternalPtrAddr(ptr);
    if (!kem) Rf_error("invalid KEM context");
    return kem;
}

static PQC_SIG *get_sig(SEXP ptr) {
    PQC_SIG *sig;
    if (TYPEOF(ptr) != EXTPTRSXP || R_ExternalPtrTag(ptr) != Rf_install("pqc_sig"))
        Rf_error("not a signature context (use sig_new())");
    sig = (PQC_SIG *)R_ExternalPtrAddr(ptr);
    if (!sig) Rf_error("invalid signature context");
    return sig;
}

/* A raw vector's bytes, after checking its type and (if size > 0) length. */
static const uint8_t *raw_input(SEXP x, const char *what, size_t size) {
    static const uint8_t empty = 0;
    if (TYPEOF(x) != RAWSXP)
        Rf_error("%s must be a raw vector", what);
    if (size && (size_t)XLENGTH(x) != size)
        Rf_error("%s must be %lu bytes, got %lu", what,
                 (unsigned long)size, (unsigned long)XLENGTH(x));
    /* RAW() of a zero-length vector need not be a usable pointer. */
    return XLENGTH(x) ? (const uint8_t *)RAW(x) : &empty;
}

static SEXP named_pair(const char *n0, SEXP v0, const char *n1, SEXP v1) {
    SEXP result = PROTECT(Rf_allocVector(VECSXP, 2));
    SEXP names = PROTECT(Rf_allocVector(STRSXP, 2));
    SET_STRING_ELT(names, 0, Rf_mkChar(n0));
    SET_STRING_ELT(names, 1, Rf_mkChar(n1));
    Rf_setAttrib(result, R_NamesSymbol, names);
    SET_VECTOR_ELT(result, 0, v0);
    SET_VECTOR_ELT(result, 1, v1);
    UNPROTECT(2);
    return result;
}

static SEXP size_scalar(size_t n) {
    return Rf_ScalarInteger((int)n);
}

/* -------------------------------------------------------------------------- */
/* Library / version / algorithm listing                                       */
/* -------------------------------------------------------------------------- */

SEXP C_pqc_init(void) {
    return Rf_ScalarInteger((int)pqc_init());
}

SEXP C_pqc_version(void) {
    return Rf_mkString(pqc_version());
}

SEXP C_pqc_status_string(SEXP status) {
    return Rf_mkString(pqc_status_string((pqc_status_t)Rf_asInteger(status)));
}

SEXP C_pqc_kem_algorithms(void) {
    int count = pqc_kem_algorithm_count();
    SEXP result = PROTECT(Rf_allocVector(STRSXP, count));
    for (int i = 0; i < count; i++) {
        SET_STRING_ELT(result, i, Rf_mkChar(pqc_kem_algorithm_name(i)));
    }
    UNPROTECT(1);
    return result;
}

SEXP C_pqc_sig_algorithms(void) {
    int count = pqc_sig_algorithm_count();
    SEXP result = PROTECT(Rf_allocVector(STRSXP, count));
    for (int i = 0; i < count; i++) {
        SET_STRING_ELT(result, i, Rf_mkChar(pqc_sig_algorithm_name(i)));
    }
    UNPROTECT(1);
    return result;
}

SEXP C_pqc_kem_is_enabled(SEXP algorithm) {
    return Rf_ScalarLogical(pqc_kem_is_enabled(CHAR(STRING_ELT(algorithm, 0))) != 0);
}

SEXP C_pqc_sig_is_enabled(SEXP algorithm) {
    return Rf_ScalarLogical(pqc_sig_is_enabled(CHAR(STRING_ELT(algorithm, 0))) != 0);
}

/* -------------------------------------------------------------------------- */
/* KEM                                                                         */
/* -------------------------------------------------------------------------- */

SEXP C_kem_new(SEXP algorithm) {
    const char *alg = CHAR(STRING_ELT(algorithm, 0));
    PQC_KEM *kem = pqc_kem_new(alg);
    if (!kem) {
        Rf_error("Unsupported KEM algorithm: %s", alg);
    }
    SEXP ptr = PROTECT(R_MakeExternalPtr(kem, Rf_install("pqc_kem"), R_NilValue));
    R_RegisterCFinalizerEx(ptr, kem_finalizer, TRUE);
    UNPROTECT(1);
    return ptr;
}

SEXP C_kem_info(SEXP kem_ptr) {
    PQC_KEM *kem = get_kem(kem_ptr);
    SEXP result = PROTECT(Rf_allocVector(VECSXP, 6));
    SEXP names = PROTECT(Rf_allocVector(STRSXP, 6));
    const char *n[6] = {"algorithm", "public_key_size", "secret_key_size",
                        "ciphertext_size", "shared_secret_size", "security_level"};
    for (int i = 0; i < 6; i++) SET_STRING_ELT(names, i, Rf_mkChar(n[i]));
    SET_VECTOR_ELT(result, 0, Rf_mkString(pqc_kem_algorithm(kem)));
    SET_VECTOR_ELT(result, 1, size_scalar(pqc_kem_public_key_size(kem)));
    SET_VECTOR_ELT(result, 2, size_scalar(pqc_kem_secret_key_size(kem)));
    SET_VECTOR_ELT(result, 3, size_scalar(pqc_kem_ciphertext_size(kem)));
    SET_VECTOR_ELT(result, 4, size_scalar(pqc_kem_shared_secret_size(kem)));
    SET_VECTOR_ELT(result, 5, Rf_ScalarInteger((int)pqc_kem_security_level(kem)));
    Rf_setAttrib(result, R_NamesSymbol, names);
    UNPROTECT(2);
    return result;
}

SEXP C_kem_keygen(SEXP kem_ptr) {
    PQC_KEM *kem = get_kem(kem_ptr);

    size_t pk_size = pqc_kem_public_key_size(kem);
    size_t sk_size = pqc_kem_secret_key_size(kem);

    SEXP pk = PROTECT(Rf_allocVector(RAWSXP, pk_size));
    SEXP sk = PROTECT(Rf_allocVector(RAWSXP, sk_size));

    pqc_status_t rc = pqc_kem_keygen(kem, RAW(pk), RAW(sk));
    if (rc != PQC_OK) {
        UNPROTECT(2);
        Rf_error("KEM keygen failed: %s", pqc_status_string(rc));
    }

    SEXP result = named_pair("public_key", pk, "secret_key", sk);
    UNPROTECT(2);
    return result;
}

SEXP C_kem_encaps(SEXP kem_ptr, SEXP public_key) {
    PQC_KEM *kem = get_kem(kem_ptr);
    const uint8_t *pk = raw_input(public_key, "public_key",
                                  pqc_kem_public_key_size(kem));

    size_t ct_size = pqc_kem_ciphertext_size(kem);
    size_t ss_size = pqc_kem_shared_secret_size(kem);

    SEXP ct = PROTECT(Rf_allocVector(RAWSXP, ct_size));
    SEXP ss = PROTECT(Rf_allocVector(RAWSXP, ss_size));

    pqc_status_t rc = pqc_kem_encaps(kem, RAW(ct), RAW(ss), pk);
    if (rc != PQC_OK) {
        UNPROTECT(2);
        Rf_error("KEM encaps failed: %s", pqc_status_string(rc));
    }

    SEXP result = named_pair("ciphertext", ct, "shared_secret", ss);
    UNPROTECT(2);
    return result;
}

SEXP C_kem_decaps(SEXP kem_ptr, SEXP ciphertext, SEXP secret_key) {
    PQC_KEM *kem = get_kem(kem_ptr);
    const uint8_t *ct = raw_input(ciphertext, "ciphertext",
                                  pqc_kem_ciphertext_size(kem));
    const uint8_t *sk = raw_input(secret_key, "secret_key",
                                  pqc_kem_secret_key_size(kem));

    size_t ss_size = pqc_kem_shared_secret_size(kem);
    SEXP ss = PROTECT(Rf_allocVector(RAWSXP, ss_size));

    pqc_status_t rc = pqc_kem_decaps(kem, RAW(ss), ct, sk);
    if (rc != PQC_OK) {
        UNPROTECT(1);
        Rf_error("KEM decaps failed: %s", pqc_status_string(rc));
    }

    UNPROTECT(1);
    return ss;
}

/* -------------------------------------------------------------------------- */
/* Signature                                                                   */
/* -------------------------------------------------------------------------- */

SEXP C_sig_new(SEXP algorithm) {
    const char *alg = CHAR(STRING_ELT(algorithm, 0));
    PQC_SIG *sig = pqc_sig_new(alg);
    if (!sig) {
        Rf_error("Unsupported signature algorithm: %s", alg);
    }
    SEXP ptr = PROTECT(R_MakeExternalPtr(sig, Rf_install("pqc_sig"), R_NilValue));
    R_RegisterCFinalizerEx(ptr, sig_finalizer, TRUE);
    UNPROTECT(1);
    return ptr;
}

SEXP C_sig_info(SEXP sig_ptr) {
    PQC_SIG *sig = get_sig(sig_ptr);
    SEXP result = PROTECT(Rf_allocVector(VECSXP, 6));
    SEXP names = PROTECT(Rf_allocVector(STRSXP, 6));
    const char *n[6] = {"algorithm", "public_key_size", "secret_key_size",
                        "max_signature_size", "security_level", "stateful"};
    for (int i = 0; i < 6; i++) SET_STRING_ELT(names, i, Rf_mkChar(n[i]));
    SET_VECTOR_ELT(result, 0, Rf_mkString(pqc_sig_algorithm(sig)));
    SET_VECTOR_ELT(result, 1, size_scalar(pqc_sig_public_key_size(sig)));
    SET_VECTOR_ELT(result, 2, size_scalar(pqc_sig_secret_key_size(sig)));
    SET_VECTOR_ELT(result, 3, size_scalar(pqc_sig_max_signature_size(sig)));
    SET_VECTOR_ELT(result, 4, Rf_ScalarInteger((int)pqc_sig_security_level(sig)));
    SET_VECTOR_ELT(result, 5, Rf_ScalarLogical(pqc_sig_is_stateful(sig) != 0));
    Rf_setAttrib(result, R_NamesSymbol, names);
    UNPROTECT(2);
    return result;
}

SEXP C_sig_keygen(SEXP sig_ptr) {
    PQC_SIG *sig = get_sig(sig_ptr);

    size_t pk_size = pqc_sig_public_key_size(sig);
    size_t sk_size = pqc_sig_secret_key_size(sig);

    SEXP pk = PROTECT(Rf_allocVector(RAWSXP, pk_size));
    SEXP sk = PROTECT(Rf_allocVector(RAWSXP, sk_size));

    pqc_status_t rc = pqc_sig_keygen(sig, RAW(pk), RAW(sk));
    if (rc != PQC_OK) {
        UNPROTECT(2);
        Rf_error("Signature keygen failed: %s", pqc_status_string(rc));
    }

    SEXP result = named_pair("public_key", pk, "secret_key", sk);
    UNPROTECT(2);
    return result;
}

SEXP C_sig_sign(SEXP sig_ptr, SEXP message, SEXP secret_key) {
    PQC_SIG *sig = get_sig(sig_ptr);
    const uint8_t *msg = raw_input(message, "message", 0);
    const uint8_t *sk = raw_input(secret_key, "secret_key",
                                  pqc_sig_secret_key_size(sig));

    size_t max_sig_size = pqc_sig_max_signature_size(sig);
    uint8_t *sig_buf = (uint8_t *)R_alloc(max_sig_size, 1);
    size_t sig_len = max_sig_size;

    pqc_status_t rc = pqc_sig_sign(sig, sig_buf, &sig_len,
                                    msg, (size_t)XLENGTH(message), sk);
    if (rc != PQC_OK) {
        Rf_error("Signature sign failed: %s", pqc_status_string(rc));
    }

    SEXP result = PROTECT(Rf_allocVector(RAWSXP, sig_len));
    memcpy(RAW(result), sig_buf, sig_len);
    UNPROTECT(1);
    return result;
}

/*
 * Stateful schemes (LMS, XMSS). R values are immutable, so the advanced
 * secret key is returned next to the signature: list(signature, secret_key).
 * The caller must keep the new key and discard the old one.
 */
SEXP C_sig_sign_stateful(SEXP sig_ptr, SEXP message, SEXP secret_key) {
    PQC_SIG *sig = get_sig(sig_ptr);
    size_t sk_size = pqc_sig_secret_key_size(sig);
    const uint8_t *msg = raw_input(message, "message", 0);
    const uint8_t *sk_in = raw_input(secret_key, "secret_key", sk_size);

    size_t max_sig_size = pqc_sig_max_signature_size(sig);
    uint8_t *sig_buf = (uint8_t *)R_alloc(max_sig_size, 1);
    size_t sig_len = max_sig_size;

    SEXP new_sk = PROTECT(Rf_allocVector(RAWSXP, sk_size));
    memcpy(RAW(new_sk), sk_in, sk_size);

    pqc_status_t rc = pqc_sig_sign_stateful(sig, sig_buf, &sig_len,
                                             msg, (size_t)XLENGTH(message),
                                             RAW(new_sk));
    if (rc != PQC_OK) {
        UNPROTECT(1);
        Rf_error("Stateful sign failed: %s", pqc_status_string(rc));
    }

    SEXP signature = PROTECT(Rf_allocVector(RAWSXP, sig_len));
    memcpy(RAW(signature), sig_buf, sig_len);
    SEXP result = named_pair("signature", signature, "secret_key", new_sk);
    UNPROTECT(2);
    return result;
}

SEXP C_sig_verify(SEXP sig_ptr, SEXP message, SEXP signature, SEXP public_key) {
    PQC_SIG *sig = get_sig(sig_ptr);
    const uint8_t *msg = raw_input(message, "message", 0);
    const uint8_t *sig_data = raw_input(signature, "signature", 0);
    const uint8_t *pk = raw_input(public_key, "public_key",
                                  pqc_sig_public_key_size(sig));

    pqc_status_t rc = pqc_sig_verify(sig,
                                      msg, (size_t)XLENGTH(message),
                                      sig_data, (size_t)XLENGTH(signature),
                                      pk);

    return Rf_ScalarLogical(rc == PQC_OK);
}
