/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * MEX gateway for libpqc, for MATLAB and GNU Octave (mkoctfile --mex).
 *
 *   pqc_mex(command, args...)
 *
 * KEM and signature contexts are kept in a table inside this MEX file and
 * handed to MATLAB as opaque uint64 handles. A handle is checked against
 * the table on every call, so a stale, forged or wrong-kind handle (one
 * that outlived a `clear mex`, or a KEM handle passed to a signature
 * command) raises an error instead of dereferencing a bad pointer. Every
 * byte-array argument is checked for class and length before the library
 * reads it.
 */

#include "mex.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <pqc/pqc.h>

/* -------------------------------------------------------------------------- */
/* Handle table                                                                */
/* -------------------------------------------------------------------------- */

enum { KIND_KEM = 1, KIND_SIG = 2 };

typedef struct {
    uint64_t id;
    int kind;
    void *ptr;
} entry_t;

static entry_t *table = NULL;
static size_t table_len = 0;
static size_t table_cap = 0;
static uint64_t next_id = 0;
static int initialized = 0;

static void free_entry(entry_t *e)
{
    if (e->kind == KIND_KEM)
        pqc_kem_free((PQC_KEM *)e->ptr);
    else if (e->kind == KIND_SIG)
        pqc_sig_free((PQC_SIG *)e->ptr);
    e->ptr = NULL;
    e->kind = 0;
    e->id = 0;
}

static void at_exit(void)
{
    size_t i;
    for (i = 0; i < table_len; i++)
        if (table[i].ptr)
            free_entry(&table[i]);
    free(table);
    table = NULL;
    table_len = table_cap = 0;
    initialized = 0;
}

static void ensure_init(void)
{
    uint8_t nonce[4];
    if (initialized)
        return;
    if (pqc_init() != PQC_OK)
        mexErrMsgIdAndTxt("pqc:init", "pqc_init failed");
    /* Handles from a previous load of this MEX file must not match ones
     * issued by this load: start the counter at a random 32-bit prefix. */
    if (pqc_randombytes(nonce, sizeof nonce) != PQC_OK)
        mexErrMsgIdAndTxt("pqc:init", "pqc_randombytes failed");
    next_id = ((uint64_t)nonce[0] << 56 | (uint64_t)nonce[1] << 48 |
               (uint64_t)nonce[2] << 40 | (uint64_t)nonce[3] << 32) | 1u;
    mexAtExit(at_exit);
    initialized = 1;
}

static uint64_t table_add(int kind, void *ptr)
{
    size_t i;
    for (i = 0; i < table_len; i++)
        if (!table[i].ptr)
            break;
    if (i == table_len) {
        if (table_len == table_cap) {
            size_t cap = table_cap ? table_cap * 2 : 16;
            entry_t *t = (entry_t *)realloc(table, cap * sizeof *t);
            if (!t) {
                if (kind == KIND_KEM) pqc_kem_free((PQC_KEM *)ptr);
                else pqc_sig_free((PQC_SIG *)ptr);
                mexErrMsgIdAndTxt("pqc:alloc", "Out of memory");
            }
            table = t;
            table_cap = cap;
        }
        table_len++;
    }
    table[i].id = next_id++;
    table[i].kind = kind;
    table[i].ptr = ptr;
    return table[i].id;
}

static entry_t *table_find(const mxArray *arg, int kind)
{
    size_t i;
    uint64_t id;
    if (!mxIsUint64(arg) || mxGetNumberOfElements(arg) != 1)
        mexErrMsgIdAndTxt("pqc:type", "Expected a scalar uint64 handle");
    id = *(const uint64_t *)mxGetData(arg);
    for (i = 0; i < table_len; i++)
        if (table[i].ptr && table[i].id == id && table[i].kind == kind)
            return &table[i];
    mexErrMsgIdAndTxt("pqc:handle", "Invalid or freed %s handle",
                      kind == KIND_KEM ? "KEM" : "signature");
    return NULL; /* not reached */
}

/* -------------------------------------------------------------------------- */
/* Argument helpers                                                            */
/* -------------------------------------------------------------------------- */

static void need_args(int nrhs, int n, const char *cmd)
{
    if (nrhs < n)
        mexErrMsgIdAndTxt("pqc:args", "%s: expected %d arguments", cmd, n - 1);
}

static char *get_string(const mxArray *arg)
{
    char *s;
    if (!mxIsChar(arg))
        mexErrMsgIdAndTxt("pqc:type", "Expected a character vector");
    s = mxArrayToString(arg);
    if (!s)
        mexErrMsgIdAndTxt("pqc:alloc", "Out of memory");
    return s;
}

/* A uint8 array argument. want == (size_t)-1 accepts any length. The C API
 * rejects NULL even for zero lengths, so an empty array maps to a pointer
 * to a static zero byte. */
static const uint8_t *get_bytes(const mxArray *arg, size_t want,
                                const char *what, size_t *len_out)
{
    static const uint8_t empty = 0;
    size_t n;
    if (!mxIsUint8(arg) || mxIsComplex(arg))
        mexErrMsgIdAndTxt("pqc:type", "%s must be a uint8 array", what);
    n = mxGetNumberOfElements(arg);
    if (want != (size_t)-1 && n != want)
        mexErrMsgIdAndTxt("pqc:length", "%s must be %u bytes, got %u", what,
                          (unsigned)want, (unsigned)n);
    if (len_out)
        *len_out = n;
    return n ? (const uint8_t *)mxGetData(arg) : &empty;
}

static mxArray *make_uint8(const uint8_t *data, size_t len)
{
    mxArray *arr = mxCreateNumericMatrix(len, 1, mxUINT8_CLASS, mxREAL);
    if (len)
        memcpy(mxGetData(arr), data, len);
    return arr;
}

static mxArray *make_handle(uint64_t id)
{
    mxArray *arr = mxCreateNumericMatrix(1, 1, mxUINT64_CLASS, mxREAL);
    *(uint64_t *)mxGetData(arr) = id;
    return arr;
}

static uint8_t *alloc_bytes(size_t n)
{
    /* mxMalloc raises a MATLAB error itself on failure. */
    return (uint8_t *)mxMalloc(n ? n : 1);
}

static void wipe_free(uint8_t *p, size_t n)
{
    pqc_memzero(p, n);
    mxFree(p);
}

static mxArray *name_list(int (*count)(void), const char *(*name)(int))
{
    int i, n = count();
    mxArray *c = mxCreateCellMatrix(n, 1);
    for (i = 0; i < n; i++)
        mxSetCell(c, i, mxCreateString(name(i)));
    return c;
}

static void fail(const char *id, const char *what, pqc_status_t rc)
{
    mexErrMsgIdAndTxt(id, "%s failed: %s (%d)", what, pqc_status_string(rc),
                      (int)rc);
}

/* -------------------------------------------------------------------------- */
/* Commands                                                                    */
/* -------------------------------------------------------------------------- */

static void cmd_kem(const char *cmd, int nlhs, mxArray *plhs[],
                    int nrhs, const mxArray *prhs[])
{
    PQC_KEM *kem;
    need_args(nrhs, 2, cmd);
    kem = (PQC_KEM *)table_find(prhs[1], KIND_KEM)->ptr;

    if (strcmp(cmd, "kem_free") == 0) {
        free_entry(table_find(prhs[1], KIND_KEM));
    } else if (strcmp(cmd, "kem_algorithm") == 0) {
        plhs[0] = mxCreateString(pqc_kem_algorithm(kem));
    } else if (strcmp(cmd, "kem_public_key_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_kem_public_key_size(kem));
    } else if (strcmp(cmd, "kem_secret_key_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_kem_secret_key_size(kem));
    } else if (strcmp(cmd, "kem_ciphertext_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_kem_ciphertext_size(kem));
    } else if (strcmp(cmd, "kem_shared_secret_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_kem_shared_secret_size(kem));
    } else if (strcmp(cmd, "kem_security_level") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_kem_security_level(kem));
    } else if (strcmp(cmd, "kem_keygen") == 0) {
        size_t pk_size = pqc_kem_public_key_size(kem);
        size_t sk_size = pqc_kem_secret_key_size(kem);
        uint8_t *pk = alloc_bytes(pk_size);
        uint8_t *sk = alloc_bytes(sk_size);
        pqc_status_t rc = pqc_kem_keygen(kem, pk, sk);
        if (rc != PQC_OK) {
            mxFree(pk);
            wipe_free(sk, sk_size);
            fail("pqc:keygen", "KEM keygen", rc);
        }
        plhs[0] = make_uint8(pk, pk_size);
        if (nlhs > 1)
            plhs[1] = make_uint8(sk, sk_size);
        mxFree(pk);
        wipe_free(sk, sk_size);
    } else if (strcmp(cmd, "kem_encaps") == 0) {
        const uint8_t *pk;
        size_t ct_size = pqc_kem_ciphertext_size(kem);
        size_t ss_size = pqc_kem_shared_secret_size(kem);
        uint8_t *ct, *ss;
        pqc_status_t rc;
        need_args(nrhs, 3, cmd);
        pk = get_bytes(prhs[2], pqc_kem_public_key_size(kem), "Public key", NULL);
        ct = alloc_bytes(ct_size);
        ss = alloc_bytes(ss_size);
        rc = pqc_kem_encaps(kem, ct, ss, pk);
        if (rc != PQC_OK) {
            mxFree(ct);
            wipe_free(ss, ss_size);
            fail("pqc:encaps", "KEM encaps", rc);
        }
        plhs[0] = make_uint8(ct, ct_size);
        if (nlhs > 1)
            plhs[1] = make_uint8(ss, ss_size);
        mxFree(ct);
        wipe_free(ss, ss_size);
    } else if (strcmp(cmd, "kem_decaps") == 0) {
        const uint8_t *ct, *sk;
        size_t ss_size = pqc_kem_shared_secret_size(kem);
        uint8_t *ss;
        pqc_status_t rc;
        need_args(nrhs, 4, cmd);
        ct = get_bytes(prhs[2], pqc_kem_ciphertext_size(kem), "Ciphertext", NULL);
        sk = get_bytes(prhs[3], pqc_kem_secret_key_size(kem), "Secret key", NULL);
        ss = alloc_bytes(ss_size);
        rc = pqc_kem_decaps(kem, ss, ct, sk);
        if (rc != PQC_OK) {
            wipe_free(ss, ss_size);
            fail("pqc:decaps", "KEM decaps", rc);
        }
        plhs[0] = make_uint8(ss, ss_size);
        wipe_free(ss, ss_size);
    } else {
        mexErrMsgIdAndTxt("pqc:cmd", "Unknown command: %s", cmd);
    }
}

static void cmd_sig(const char *cmd, int nlhs, mxArray *plhs[],
                    int nrhs, const mxArray *prhs[])
{
    PQC_SIG *sig;
    need_args(nrhs, 2, cmd);
    sig = (PQC_SIG *)table_find(prhs[1], KIND_SIG)->ptr;

    if (strcmp(cmd, "sig_free") == 0) {
        free_entry(table_find(prhs[1], KIND_SIG));
    } else if (strcmp(cmd, "sig_algorithm") == 0) {
        plhs[0] = mxCreateString(pqc_sig_algorithm(sig));
    } else if (strcmp(cmd, "sig_public_key_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_sig_public_key_size(sig));
    } else if (strcmp(cmd, "sig_secret_key_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_sig_secret_key_size(sig));
    } else if (strcmp(cmd, "sig_max_signature_size") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_sig_max_signature_size(sig));
    } else if (strcmp(cmd, "sig_security_level") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_sig_security_level(sig));
    } else if (strcmp(cmd, "sig_is_stateful") == 0) {
        plhs[0] = mxCreateLogicalScalar(pqc_sig_is_stateful(sig) != 0);
    } else if (strcmp(cmd, "sig_keygen") == 0) {
        size_t pk_size = pqc_sig_public_key_size(sig);
        size_t sk_size = pqc_sig_secret_key_size(sig);
        uint8_t *pk = alloc_bytes(pk_size);
        uint8_t *sk = alloc_bytes(sk_size);
        pqc_status_t rc = pqc_sig_keygen(sig, pk, sk);
        if (rc != PQC_OK) {
            mxFree(pk);
            wipe_free(sk, sk_size);
            fail("pqc:keygen", "Signature keygen", rc);
        }
        plhs[0] = make_uint8(pk, pk_size);
        if (nlhs > 1)
            plhs[1] = make_uint8(sk, sk_size);
        mxFree(pk);
        wipe_free(sk, sk_size);
    } else if (strcmp(cmd, "sig_sign") == 0 ||
               strcmp(cmd, "sig_sign_stateful") == 0) {
        int stateful = strcmp(cmd, "sig_sign_stateful") == 0;
        size_t sk_size = pqc_sig_secret_key_size(sig);
        size_t max_sig = pqc_sig_max_signature_size(sig);
        size_t msg_len, sig_len = max_sig;
        const uint8_t *msg, *sk_in;
        uint8_t *sk, *sig_buf;
        pqc_status_t rc;
        need_args(nrhs, 4, cmd);
        msg = get_bytes(prhs[2], (size_t)-1, "Message", &msg_len);
        sk_in = get_bytes(prhs[3], sk_size, "Secret key", NULL);
        /* Work on a copy: MATLAB arrays are values, and a stateful scheme
         * returns its advanced key as a second output instead. */
        sk = alloc_bytes(sk_size);
        memcpy(sk, sk_in, sk_size);
        sig_buf = alloc_bytes(max_sig);
        if (stateful)
            rc = pqc_sig_sign_stateful(sig, sig_buf, &sig_len, msg, msg_len, sk);
        else
            rc = pqc_sig_sign(sig, sig_buf, &sig_len, msg, msg_len, sk);
        if (rc != PQC_OK) {
            mxFree(sig_buf);
            wipe_free(sk, sk_size);
            fail("pqc:sign", "Signature sign", rc);
        }
        plhs[0] = make_uint8(sig_buf, sig_len);
        if (nlhs > 1)
            plhs[1] = make_uint8(sk, sk_size);
        mxFree(sig_buf);
        wipe_free(sk, sk_size);
    } else if (strcmp(cmd, "sig_verify") == 0) {
        const uint8_t *msg, *sig_data, *pk;
        size_t msg_len, sig_len;
        pqc_status_t rc;
        need_args(nrhs, 5, cmd);
        msg = get_bytes(prhs[2], (size_t)-1, "Message", &msg_len);
        sig_data = get_bytes(prhs[3], (size_t)-1, "Signature", &sig_len);
        pk = get_bytes(prhs[4], pqc_sig_public_key_size(sig), "Public key", NULL);
        rc = pqc_sig_verify(sig, msg, msg_len, sig_data, sig_len, pk);
        plhs[0] = mxCreateLogicalScalar(rc == PQC_OK);
    } else {
        mexErrMsgIdAndTxt("pqc:cmd", "Unknown command: %s", cmd);
    }
}

void mexFunction(int nlhs, mxArray *plhs[], int nrhs, const mxArray *prhs[])
{
    char cmd[64];

    ensure_init();

    if (nrhs < 1 || !mxIsChar(prhs[0]) ||
        mxGetString(prhs[0], cmd, sizeof cmd) != 0)
        mexErrMsgIdAndTxt("pqc:args", "First argument must be a command name");

    if (strcmp(cmd, "version") == 0) {
        plhs[0] = mxCreateString(pqc_version());
    } else if (strcmp(cmd, "init") == 0) {
        plhs[0] = mxCreateDoubleScalar((double)pqc_init());
    } else if (strcmp(cmd, "status_string") == 0) {
        need_args(nrhs, 2, cmd);
        if (!mxIsNumeric(prhs[1]) || mxGetNumberOfElements(prhs[1]) != 1)
            mexErrMsgIdAndTxt("pqc:type", "Expected a numeric status code");
        plhs[0] = mxCreateString(
            pqc_status_string((pqc_status_t)(int)mxGetScalar(prhs[1])));
    } else if (strcmp(cmd, "kem_algorithms") == 0) {
        plhs[0] = name_list(pqc_kem_algorithm_count, pqc_kem_algorithm_name);
    } else if (strcmp(cmd, "sig_algorithms") == 0) {
        plhs[0] = name_list(pqc_sig_algorithm_count, pqc_sig_algorithm_name);
    } else if (strcmp(cmd, "kem_new") == 0 || strcmp(cmd, "sig_new") == 0) {
        int is_kem = cmd[0] == 'k';
        char *alg;
        void *ptr;
        need_args(nrhs, 2, cmd);
        alg = get_string(prhs[1]);
        ptr = is_kem ? (void *)pqc_kem_new(alg) : (void *)pqc_sig_new(alg);
        mxFree(alg);
        /* 0 means "not available"; the classes turn it into an error. */
        plhs[0] = make_handle(ptr ? table_add(is_kem ? KIND_KEM : KIND_SIG, ptr)
                                  : 0);
    } else if (strncmp(cmd, "kem_", 4) == 0) {
        cmd_kem(cmd, nlhs, plhs, nrhs, prhs);
    } else if (strncmp(cmd, "sig_", 4) == 0) {
        cmd_sig(cmd, nlhs, plhs, nrhs, prhs);
    } else {
        mexErrMsgIdAndTxt("pqc:cmd", "Unknown command: %s", cmd);
    }
}
