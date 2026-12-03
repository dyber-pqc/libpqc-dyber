/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Regression test: concurrent first use of the algorithm registries.
 *
 * The KEM and signature registries are filled lazily by the first call that
 * needs them. Before src/core/common/once.h they set their "initialized"
 * flag first and registered afterwards, so a second thread arriving during
 * registration skipped it and searched a half-filled table:
 * pqc_sig_new("ML-DSA-65") could return NULL, and the algorithm count could
 * be short. Found through the Rust bindings' parallel tests.
 *
 * THREADS threads start together (released by a shared flag) and each makes
 * the library's very first registry calls. Every one must find the
 * algorithms and see the same counts. This process makes no other library
 * call before the threads start.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc/pqc.h"

#if defined(_WIN32)
#include <windows.h>
#include <process.h>
typedef HANDLE thread_t;
#define THREAD_RET unsigned __stdcall
#else
#include <pthread.h>
typedef pthread_t thread_t;
#define THREAD_RET void *
#endif

#define THREADS 16

static volatile int go;
static int kem_count[THREADS], sig_count[THREADS];
static int kem_ok[THREADS], sig_ok[THREADS];

static THREAD_RET worker(void *arg)
{
    int id = (int)(size_t)arg;
    while (!go) { /* spin until every thread is ready */ }

    PQC_SIG *s = pqc_sig_new("ML-DSA-65");
    PQC_KEM *k = pqc_kem_new("ML-KEM-768");
    sig_ok[id] = s != NULL;
    kem_ok[id] = k != NULL;
    sig_count[id] = pqc_sig_algorithm_count();
    kem_count[id] = pqc_kem_algorithm_count();
    pqc_sig_free(s);
    pqc_kem_free(k);
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
}

int main(void)
{
    thread_t t[THREADS];
    int failures = 0;

    for (int i = 0; i < THREADS; i++) {
#if defined(_WIN32)
        t[i] = (HANDLE)_beginthreadex(NULL, 0, worker, (void *)(size_t)i, 0, NULL);
        if (!t[i]) { fprintf(stderr, "thread create failed\n"); return 2; }
#else
        if (pthread_create(&t[i], NULL, worker, (void *)(size_t)i) != 0) {
            fprintf(stderr, "thread create failed\n");
            return 2;
        }
#endif
    }
    go = 1;
    for (int i = 0; i < THREADS; i++) {
#if defined(_WIN32)
        WaitForSingleObject(t[i], INFINITE);
        CloseHandle(t[i]);
#else
        pthread_join(t[i], NULL);
#endif
    }

    for (int i = 0; i < THREADS; i++) {
        if (!sig_ok[i] || !kem_ok[i]) {
            fprintf(stderr, "FAIL: thread %d: pqc_sig_new %s, pqc_kem_new %s\n",
                    i, sig_ok[i] ? "ok" : "NULL", kem_ok[i] ? "ok" : "NULL");
            failures++;
        }
        if (sig_count[i] != sig_count[0] || kem_count[i] != kem_count[0]) {
            fprintf(stderr, "FAIL: thread %d saw %d KEMs / %d signatures, "
                            "thread 0 saw %d / %d\n", i, kem_count[i],
                    sig_count[i], kem_count[0], sig_count[0]);
            failures++;
        }
    }
    if (sig_count[0] != pqc_sig_algorithm_count() ||
        kem_count[0] != pqc_kem_algorithm_count()) {
        fprintf(stderr, "FAIL: counts seen by the threads are not the final ones\n");
        failures++;
    }

    printf("%s: %d threads, %d KEMs, %d signature schemes\n",
           failures ? "FAIL" : "PASS", THREADS, kem_count[0], sig_count[0]);
    return failures ? 1 : 0;
}
