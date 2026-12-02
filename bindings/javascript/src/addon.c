/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Node.js N-API C addon for libpqc.
 *
 * Every function takes the algorithm name as its first argument and
 * creates (and frees) its own context, so the JavaScript objects hold no
 * native state. Byte inputs are Buffers or Uint8Arrays; their lengths are
 * checked against the algorithm's sizes before anything reaches libpqc,
 * which reads keys and ciphertexts at their full fixed length.
 *
 * Errors are thrown as Error objects with two extra properties:
 *   code    the libpqc status name, e.g. "PQC_ERROR_NOT_SUPPORTED"
 *   status  the libpqc status value, e.g. -4
 * lib/errors.js turns them into PQCError.
 */

#include <node_api.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <pqc/pqc.h>

/* -------------------------------------------------------------------------- */
/* Errors                                                                      */
/* -------------------------------------------------------------------------- */

static const char *status_code(pqc_status_t st)
{
    switch (st) {
    case PQC_OK:                         return "PQC_OK";
    case PQC_ERROR:                      return "PQC_ERROR";
    case PQC_ERROR_INVALID_ARGUMENT:     return "PQC_ERROR_INVALID_ARGUMENT";
    case PQC_ERROR_ALLOC:                return "PQC_ERROR_ALLOC";
    case PQC_ERROR_NOT_SUPPORTED:        return "PQC_ERROR_NOT_SUPPORTED";
    case PQC_ERROR_INVALID_KEY:          return "PQC_ERROR_INVALID_KEY";
    case PQC_ERROR_VERIFICATION_FAILED:  return "PQC_ERROR_VERIFICATION_FAILED";
    case PQC_ERROR_DECAPSULATION_FAILED: return "PQC_ERROR_DECAPSULATION_FAILED";
    case PQC_ERROR_RNG_FAILED:           return "PQC_ERROR_RNG_FAILED";
    case PQC_ERROR_BUFFER_TOO_SMALL:     return "PQC_ERROR_BUFFER_TOO_SMALL";
    case PQC_ERROR_INTERNAL:             return "PQC_ERROR_INTERNAL";
    case PQC_ERROR_STATE_EXHAUSTED:      return "PQC_ERROR_STATE_EXHAUSTED";
    case PQC_ERROR_STATE_PERSIST_FAILED: return "PQC_ERROR_STATE_PERSIST_FAILED";
    }
    return "PQC_ERROR";
}

/* Throw Error(msg) with .code and .status set. Always returns NULL. */
static napi_value throw_status(napi_env env, pqc_status_t st, const char *msg)
{
    napi_value code, message, error, status;
    bool pending = false;

    napi_is_exception_pending(env, &pending);
    if (pending)
        return NULL;
    if (napi_create_string_utf8(env, status_code(st), NAPI_AUTO_LENGTH, &code) != napi_ok ||
        napi_create_string_utf8(env, msg, NAPI_AUTO_LENGTH, &message) != napi_ok ||
        napi_create_error(env, code, message, &error) != napi_ok ||
        napi_create_int32(env, (int32_t)st, &status) != napi_ok ||
        napi_set_named_property(env, error, "status", status) != napi_ok) {
        napi_throw_error(env, status_code(st), msg);
        return NULL;
    }
    napi_throw(env, error);
    return NULL;
}

static napi_value throw_type(napi_env env, const char *msg)
{
    bool pending = false;
    napi_is_exception_pending(env, &pending);
    if (!pending)
        napi_throw_type_error(env, NULL, msg);
    return NULL;
}

#define CHECK_NAPI(env, call)                                            \
    do {                                                                 \
        if ((call) != napi_ok)                                           \
            return throw_status((env), PQC_ERROR_INTERNAL,               \
                                "N-API call failed: " #call);           \
    } while (0)

/* -------------------------------------------------------------------------- */
/* Argument helpers                                                            */
/* -------------------------------------------------------------------------- */

#define MAX_ALG_NAME 128

/* Read argv[i] as an algorithm name into buf. Returns 0 on success. */
static int get_alg(napi_env env, napi_value v, char *buf, size_t bufsize)
{
    napi_valuetype t;
    size_t len = 0;

    if (napi_typeof(env, v, &t) != napi_ok || t != napi_string) {
        throw_type(env, "algorithm must be a string");
        return -1;
    }
    if (napi_get_value_string_utf8(env, v, NULL, 0, &len) != napi_ok) {
        throw_type(env, "algorithm must be a string");
        return -1;
    }
    if (len == 0 || len >= bufsize) {
        throw_status(env, PQC_ERROR_NOT_SUPPORTED, "unsupported algorithm");
        return -1;
    }
    if (napi_get_value_string_utf8(env, v, buf, bufsize, &len) != napi_ok) {
        throw_type(env, "algorithm must be a string");
        return -1;
    }
    /* An embedded NUL would make libpqc see a different, shorter name. */
    if (strlen(buf) != len) {
        throw_status(env, PQC_ERROR_NOT_SUPPORTED, "unsupported algorithm");
        return -1;
    }
    return 0;
}

/*
 * Read a Buffer or Uint8Array (a Buffer is a Uint8Array). *data may be
 * NULL for an empty input. Returns 0 on success.
 *
 * napi_is_buffer() is not used: newer Node versions accept any
 * ArrayBufferView there, and a Uint16Array's length is not its byte length.
 */
static int get_bytes(napi_env env, napi_value v, const char *what,
                     uint8_t **data, size_t *len)
{
    bool ok = false;
    char msg[96];

    if (napi_is_typedarray(env, v, &ok) == napi_ok && ok) {
        napi_typedarray_type type;
        void *p = NULL;
        size_t n = 0;
        if (napi_get_typedarray_info(env, v, &type, &n, &p, NULL, NULL) != napi_ok)
            goto bad;
        if (type != napi_uint8_array && type != napi_uint8_clamped_array)
            goto bad;
        *data = (uint8_t *)p;
        *len = n;
        return 0;
    }
bad:
    snprintf(msg, sizeof(msg), "%s must be a Buffer or Uint8Array", what);
    throw_type(env, msg);
    return -1;
}

static int check_len(napi_env env, const char *what, size_t got, size_t want)
{
    char msg[128];
    if (got == want)
        return 0;
    snprintf(msg, sizeof(msg), "%s must be %lu bytes, got %lu", what,
             (unsigned long)want, (unsigned long)got);
    throw_status(env, PQC_ERROR_INVALID_ARGUMENT, msg);
    return -1;
}

/* Get exactly n arguments into argv. */
static int get_args(napi_env env, napi_callback_info info, size_t n, napi_value *argv)
{
    size_t argc = n;
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok) {
        throw_status(env, PQC_ERROR_INTERNAL, "napi_get_cb_info failed");
        return -1;
    }
    if (argc < n) {
        throw_type(env, "missing argument");
        return -1;
    }
    return 0;
}

static PQC_KEM *open_kem(napi_env env, napi_value name)
{
    char alg[MAX_ALG_NAME];
    PQC_KEM *kem;
    if (get_alg(env, name, alg, sizeof(alg)) != 0)
        return NULL;
    kem = pqc_kem_new(alg);
    if (!kem)
        throw_status(env, PQC_ERROR_NOT_SUPPORTED, "unsupported KEM algorithm");
    return kem;
}

static PQC_SIG *open_sig(napi_env env, napi_value name)
{
    char alg[MAX_ALG_NAME];
    PQC_SIG *sig;
    if (get_alg(env, name, alg, sizeof(alg)) != 0)
        return NULL;
    sig = pqc_sig_new(alg);
    if (!sig)
        throw_status(env, PQC_ERROR_NOT_SUPPORTED, "unsupported signature algorithm");
    return sig;
}

/* Copy bytes into a new Buffer; NULL (with an exception pending) on failure. */
static napi_value make_buffer(napi_env env, const uint8_t *data, size_t len)
{
    napi_value out;
    void *dst = NULL;
    if (napi_create_buffer(env, len, &dst, &out) != napi_ok)
        return throw_status(env, PQC_ERROR_ALLOC, "cannot allocate Buffer");
    if (len)
        memcpy(dst, data, len);
    return out;
}

static napi_value set_size(napi_env env, napi_value obj, const char *key, size_t v)
{
    napi_value n;
    if (napi_create_double(env, (double)v, &n) != napi_ok ||
        napi_set_named_property(env, obj, key, n) != napi_ok)
        return throw_status(env, PQC_ERROR_INTERNAL, "cannot set property");
    return obj;
}

/* -------------------------------------------------------------------------- */
/* Library                                                                     */
/* -------------------------------------------------------------------------- */

static napi_value js_init(napi_env env, napi_callback_info info)
{
    napi_value undef;
    pqc_status_t st = pqc_init();
    (void)info;
    if (st != PQC_OK)
        return throw_status(env, st, "pqc_init failed");
    CHECK_NAPI(env, napi_get_undefined(env, &undef));
    return undef;
}

static napi_value js_version(napi_env env, napi_callback_info info)
{
    napi_value result;
    (void)info;
    CHECK_NAPI(env, napi_create_string_utf8(env, pqc_version(), NAPI_AUTO_LENGTH, &result));
    return result;
}

static napi_value name_list(napi_env env, int (*count)(void), const char *(*name)(int))
{
    int n = count();
    napi_value arr;
    CHECK_NAPI(env, napi_create_array_with_length(env, n > 0 ? (size_t)n : 0, &arr));
    for (int i = 0; i < n; i++) {
        napi_value s;
        const char *nm = name(i);
        if (!nm)
            continue;
        CHECK_NAPI(env, napi_create_string_utf8(env, nm, NAPI_AUTO_LENGTH, &s));
        CHECK_NAPI(env, napi_set_element(env, arr, (uint32_t)i, s));
    }
    return arr;
}

static napi_value js_kem_algorithms(napi_env env, napi_callback_info info)
{
    (void)info;
    return name_list(env, pqc_kem_algorithm_count, pqc_kem_algorithm_name);
}

static napi_value js_sig_algorithms(napi_env env, napi_callback_info info)
{
    (void)info;
    return name_list(env, pqc_sig_algorithm_count, pqc_sig_algorithm_name);
}

/* -------------------------------------------------------------------------- */
/* KEM                                                                         */
/* -------------------------------------------------------------------------- */

/* kemInfo(alg) -> { algorithm, publicKeySize, secretKeySize, ciphertextSize,
 *                   sharedSecretSize, securityLevel } */
static napi_value js_kem_info(napi_env env, napi_callback_info info)
{
    napi_value argv[1], obj, name, level;
    PQC_KEM *kem;

    if (get_args(env, info, 1, argv) != 0 || !(kem = open_kem(env, argv[0])))
        return NULL;
    if (napi_create_object(env, &obj) != napi_ok ||
        napi_create_string_utf8(env, pqc_kem_algorithm(kem), NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_set_named_property(env, obj, "algorithm", name) != napi_ok ||
        napi_create_int32(env, (int32_t)pqc_kem_security_level(kem), &level) != napi_ok ||
        napi_set_named_property(env, obj, "securityLevel", level) != napi_ok ||
        !set_size(env, obj, "publicKeySize", pqc_kem_public_key_size(kem)) ||
        !set_size(env, obj, "secretKeySize", pqc_kem_secret_key_size(kem)) ||
        !set_size(env, obj, "ciphertextSize", pqc_kem_ciphertext_size(kem)) ||
        !set_size(env, obj, "sharedSecretSize", pqc_kem_shared_secret_size(kem))) {
        pqc_kem_free(kem);
        return throw_status(env, PQC_ERROR_INTERNAL, "cannot build info object");
    }
    pqc_kem_free(kem);
    return obj;
}

/* kemKeygen(alg) -> { publicKey, secretKey } */
static napi_value js_kem_keygen(napi_env env, napi_callback_info info)
{
    napi_value argv[1], result = NULL, pkb, skb;
    PQC_KEM *kem;
    uint8_t *pk, *sk;
    size_t pk_size, sk_size;
    pqc_status_t st;

    if (get_args(env, info, 1, argv) != 0 || !(kem = open_kem(env, argv[0])))
        return NULL;
    pk_size = pqc_kem_public_key_size(kem);
    sk_size = pqc_kem_secret_key_size(kem);
    pk = (uint8_t *)malloc(pk_size);
    sk = (uint8_t *)pqc_malloc(sk_size);
    if (!pk || !sk) {
        st = PQC_ERROR_ALLOC;
    } else {
        st = pqc_kem_keygen(kem, pk, sk);
    }
    if (st != PQC_OK) {
        throw_status(env, st, "KEM key generation failed");
    } else if ((pkb = make_buffer(env, pk, pk_size)) &&
               (skb = make_buffer(env, sk, sk_size)) &&
               napi_create_object(env, &result) == napi_ok &&
               napi_set_named_property(env, result, "publicKey", pkb) == napi_ok &&
               napi_set_named_property(env, result, "secretKey", skb) == napi_ok) {
        /* result is complete */
    } else {
        result = throw_status(env, PQC_ERROR_INTERNAL, "cannot build result");
    }
    free(pk);
    if (sk)
        pqc_free(sk, sk_size);
    pqc_kem_free(kem);
    return result;
}

/* kemEncaps(alg, publicKey) -> { ciphertext, sharedSecret } */
static napi_value js_kem_encaps(napi_env env, napi_callback_info info)
{
    napi_value argv[2], result = NULL, ctb, ssb;
    PQC_KEM *kem;
    uint8_t *pk = NULL, *ct, *ss;
    size_t pk_len = 0, ct_size, ss_size;
    pqc_status_t st;

    if (get_args(env, info, 2, argv) != 0 || !(kem = open_kem(env, argv[0])))
        return NULL;
    if (get_bytes(env, argv[1], "publicKey", &pk, &pk_len) != 0 ||
        check_len(env, "publicKey", pk_len, pqc_kem_public_key_size(kem)) != 0) {
        pqc_kem_free(kem);
        return NULL;
    }
    ct_size = pqc_kem_ciphertext_size(kem);
    ss_size = pqc_kem_shared_secret_size(kem);
    ct = (uint8_t *)malloc(ct_size);
    ss = (uint8_t *)pqc_malloc(ss_size);
    if (!ct || !ss)
        st = PQC_ERROR_ALLOC;
    else
        st = pqc_kem_encaps(kem, ct, ss, pk);
    if (st != PQC_OK) {
        throw_status(env, st, "KEM encapsulation failed");
    } else if ((ctb = make_buffer(env, ct, ct_size)) &&
               (ssb = make_buffer(env, ss, ss_size)) &&
               napi_create_object(env, &result) == napi_ok &&
               napi_set_named_property(env, result, "ciphertext", ctb) == napi_ok &&
               napi_set_named_property(env, result, "sharedSecret", ssb) == napi_ok) {
        /* result is complete */
    } else {
        result = throw_status(env, PQC_ERROR_INTERNAL, "cannot build result");
    }
    free(ct);
    if (ss)
        pqc_free(ss, ss_size);
    pqc_kem_free(kem);
    return result;
}

/* kemDecaps(alg, ciphertext, secretKey) -> sharedSecret */
static napi_value js_kem_decaps(napi_env env, napi_callback_info info)
{
    napi_value argv[3], result = NULL;
    PQC_KEM *kem;
    uint8_t *ct = NULL, *sk = NULL, *ss;
    size_t ct_len = 0, sk_len = 0, ss_size;
    pqc_status_t st;

    if (get_args(env, info, 3, argv) != 0 || !(kem = open_kem(env, argv[0])))
        return NULL;
    if (get_bytes(env, argv[1], "ciphertext", &ct, &ct_len) != 0 ||
        get_bytes(env, argv[2], "secretKey", &sk, &sk_len) != 0 ||
        check_len(env, "ciphertext", ct_len, pqc_kem_ciphertext_size(kem)) != 0 ||
        check_len(env, "secretKey", sk_len, pqc_kem_secret_key_size(kem)) != 0) {
        pqc_kem_free(kem);
        return NULL;
    }
    ss_size = pqc_kem_shared_secret_size(kem);
    ss = (uint8_t *)pqc_malloc(ss_size);
    st = ss ? pqc_kem_decaps(kem, ss, ct, sk) : PQC_ERROR_ALLOC;
    if (st != PQC_OK)
        throw_status(env, st, "KEM decapsulation failed");
    else
        result = make_buffer(env, ss, ss_size);
    if (ss)
        pqc_free(ss, ss_size);
    pqc_kem_free(kem);
    return result;
}

/* -------------------------------------------------------------------------- */
/* Signatures                                                                  */
/* -------------------------------------------------------------------------- */

/* sigInfo(alg) -> { algorithm, publicKeySize, secretKeySize, maxSignatureSize,
 *                   securityLevel, isStateful } */
static napi_value js_sig_info(napi_env env, napi_callback_info info)
{
    napi_value argv[1], obj, name, level, stateful;
    PQC_SIG *sig;

    if (get_args(env, info, 1, argv) != 0 || !(sig = open_sig(env, argv[0])))
        return NULL;
    if (napi_create_object(env, &obj) != napi_ok ||
        napi_create_string_utf8(env, pqc_sig_algorithm(sig), NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_set_named_property(env, obj, "algorithm", name) != napi_ok ||
        napi_create_int32(env, (int32_t)pqc_sig_security_level(sig), &level) != napi_ok ||
        napi_set_named_property(env, obj, "securityLevel", level) != napi_ok ||
        napi_get_boolean(env, pqc_sig_is_stateful(sig) != 0, &stateful) != napi_ok ||
        napi_set_named_property(env, obj, "isStateful", stateful) != napi_ok ||
        !set_size(env, obj, "publicKeySize", pqc_sig_public_key_size(sig)) ||
        !set_size(env, obj, "secretKeySize", pqc_sig_secret_key_size(sig)) ||
        !set_size(env, obj, "maxSignatureSize", pqc_sig_max_signature_size(sig))) {
        pqc_sig_free(sig);
        return throw_status(env, PQC_ERROR_INTERNAL, "cannot build info object");
    }
    pqc_sig_free(sig);
    return obj;
}

/* sigKeygen(alg) -> { publicKey, secretKey } */
static napi_value js_sig_keygen(napi_env env, napi_callback_info info)
{
    napi_value argv[1], result = NULL, pkb, skb;
    PQC_SIG *sig;
    uint8_t *pk, *sk;
    size_t pk_size, sk_size;
    pqc_status_t st;

    if (get_args(env, info, 1, argv) != 0 || !(sig = open_sig(env, argv[0])))
        return NULL;
    pk_size = pqc_sig_public_key_size(sig);
    sk_size = pqc_sig_secret_key_size(sig);
    pk = (uint8_t *)malloc(pk_size);
    sk = (uint8_t *)pqc_malloc(sk_size);
    if (!pk || !sk)
        st = PQC_ERROR_ALLOC;
    else
        st = pqc_sig_keygen(sig, pk, sk);
    if (st != PQC_OK) {
        throw_status(env, st, "signature key generation failed");
    } else if ((pkb = make_buffer(env, pk, pk_size)) &&
               (skb = make_buffer(env, sk, sk_size)) &&
               napi_create_object(env, &result) == napi_ok &&
               napi_set_named_property(env, result, "publicKey", pkb) == napi_ok &&
               napi_set_named_property(env, result, "secretKey", skb) == napi_ok) {
        /* result is complete */
    } else {
        result = throw_status(env, PQC_ERROR_INTERNAL, "cannot build result");
    }
    free(pk);
    if (sk)
        pqc_free(sk, sk_size);
    pqc_sig_free(sig);
    return result;
}

/*
 * Shared by sigSign and sigSignStateful.
 *
 * Stateful: the secret key Buffer is updated in place, and only when
 * signing succeeded. libpqc advances the key before it returns, so the
 * caller must persist the updated key before using the signature;
 * signing twice with the same key state would reuse a one-time key.
 */
static napi_value sign_common(napi_env env, napi_callback_info info, int stateful)
{
    static const uint8_t empty[1] = {0};
    napi_value argv[3], result = NULL;
    PQC_SIG *sig;
    uint8_t *msg = NULL, *sk = NULL, *sk_copy = NULL, *sigbuf = NULL;
    size_t msg_len = 0, sk_len = 0, sk_size, max_len, sig_len;
    pqc_status_t st;

    if (get_args(env, info, 3, argv) != 0 || !(sig = open_sig(env, argv[0])))
        return NULL;
    if (get_bytes(env, argv[1], "message", &msg, &msg_len) != 0 ||
        get_bytes(env, argv[2], "secretKey", &sk, &sk_len) != 0) {
        pqc_sig_free(sig);
        return NULL;
    }
    sk_size = pqc_sig_secret_key_size(sig);
    if (check_len(env, "secretKey", sk_len, sk_size) != 0) {
        pqc_sig_free(sig);
        return NULL;
    }
    if (!stateful && pqc_sig_is_stateful(sig)) {
        pqc_sig_free(sig);
        return throw_status(env, PQC_ERROR_NOT_SUPPORTED,
                            "stateful algorithm: use signStateful()");
    }
    if (stateful && !pqc_sig_is_stateful(sig)) {
        pqc_sig_free(sig);
        return throw_status(env, PQC_ERROR_NOT_SUPPORTED,
                            "not a stateful algorithm: use sign()");
    }
    max_len = pqc_sig_max_signature_size(sig);
    sig_len = max_len;
    sigbuf = (uint8_t *)malloc(max_len);
    /*
     * Sign from a private copy of the key: the Buffer's memory belongs to
     * JavaScript, and a stateful key must change only if signing succeeds.
     */
    sk_copy = (uint8_t *)pqc_malloc(sk_size);
    if (!sigbuf || !sk_copy) {
        st = PQC_ERROR_ALLOC;
    } else {
        memcpy(sk_copy, sk, sk_size);
        if (stateful)
            st = pqc_sig_sign_stateful(sig, sigbuf, &sig_len,
                                       msg_len ? msg : empty, msg_len, sk_copy);
        else
            st = pqc_sig_sign(sig, sigbuf, &sig_len,
                              msg_len ? msg : empty, msg_len, sk_copy);
    }
    if (st != PQC_OK) {
        throw_status(env, st, "signing failed");
    } else {
        result = make_buffer(env, sigbuf, sig_len);
        if (result && stateful)
            memcpy(sk, sk_copy, sk_size);
    }
    free(sigbuf);
    if (sk_copy)
        pqc_free(sk_copy, sk_size);
    pqc_sig_free(sig);
    return result;
}

/* sigSign(alg, message, secretKey) -> signature */
static napi_value js_sig_sign(napi_env env, napi_callback_info info)
{
    return sign_common(env, info, 0);
}

/* sigSignStateful(alg, message, secretKey) -> signature; updates secretKey */
static napi_value js_sig_sign_stateful(napi_env env, napi_callback_info info)
{
    return sign_common(env, info, 1);
}

/* sigVerify(alg, message, signature, publicKey) -> boolean */
static napi_value js_sig_verify(napi_env env, napi_callback_info info)
{
    static const uint8_t empty[1] = {0};
    napi_value argv[4], result;
    PQC_SIG *sig;
    uint8_t *msg = NULL, *sg = NULL, *pk = NULL;
    size_t msg_len = 0, sig_len = 0, pk_len = 0;
    pqc_status_t st;

    if (get_args(env, info, 4, argv) != 0 || !(sig = open_sig(env, argv[0])))
        return NULL;
    if (get_bytes(env, argv[1], "message", &msg, &msg_len) != 0 ||
        get_bytes(env, argv[2], "signature", &sg, &sig_len) != 0 ||
        get_bytes(env, argv[3], "publicKey", &pk, &pk_len) != 0 ||
        check_len(env, "publicKey", pk_len, pqc_sig_public_key_size(sig)) != 0) {
        pqc_sig_free(sig);
        return NULL;
    }
    if (sig_len == 0) {
        st = PQC_ERROR_VERIFICATION_FAILED;
    } else {
        st = pqc_sig_verify(sig, msg_len ? msg : empty, msg_len, sg, sig_len, pk);
    }
    pqc_sig_free(sig);
    if (st != PQC_OK && st != PQC_ERROR_VERIFICATION_FAILED)
        return throw_status(env, st, "verification error");
    CHECK_NAPI(env, napi_get_boolean(env, st == PQC_OK, &result));
    return result;
}

/* -------------------------------------------------------------------------- */
/* Module initialization                                                       */
/* -------------------------------------------------------------------------- */

static napi_value Init(napi_env env, napi_value exports)
{
    pqc_status_t st = pqc_init();
    napi_property_descriptor props[] = {
        {"init",            NULL, js_init,              NULL, NULL, NULL, napi_default, NULL},
        {"version",         NULL, js_version,           NULL, NULL, NULL, napi_default, NULL},
        {"kemAlgorithms",   NULL, js_kem_algorithms,    NULL, NULL, NULL, napi_default, NULL},
        {"sigAlgorithms",   NULL, js_sig_algorithms,    NULL, NULL, NULL, napi_default, NULL},
        {"kemInfo",         NULL, js_kem_info,          NULL, NULL, NULL, napi_default, NULL},
        {"kemKeygen",       NULL, js_kem_keygen,        NULL, NULL, NULL, napi_default, NULL},
        {"kemEncaps",       NULL, js_kem_encaps,        NULL, NULL, NULL, napi_default, NULL},
        {"kemDecaps",       NULL, js_kem_decaps,        NULL, NULL, NULL, napi_default, NULL},
        {"sigInfo",         NULL, js_sig_info,          NULL, NULL, NULL, napi_default, NULL},
        {"sigKeygen",       NULL, js_sig_keygen,        NULL, NULL, NULL, napi_default, NULL},
        {"sigSign",         NULL, js_sig_sign,          NULL, NULL, NULL, napi_default, NULL},
        {"sigSignStateful", NULL, js_sig_sign_stateful, NULL, NULL, NULL, napi_default, NULL},
        {"sigVerify",       NULL, js_sig_verify,        NULL, NULL, NULL, napi_default, NULL},
    };

    if (st != PQC_OK)
        return throw_status(env, st, "pqc_init failed");
    if (napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props) != napi_ok)
        return throw_status(env, PQC_ERROR_INTERNAL, "cannot define exports");
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
