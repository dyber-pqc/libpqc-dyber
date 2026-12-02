/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Random number generator: argument handling, the pqc_set_rng() override,
 * and fork safety (src/core/common/rand.c).
 *
 * Fork safety: the library keeps no random state of its own, so a child
 * created by fork() must never produce the bytes its parent produces.
 * On POSIX this test forks repeatedly; parent and children each draw
 * random bytes and generate an ML-KEM-768 key pair after the fork, and
 * every draw and every public key must be distinct. A second thread keeps
 * calling pqc_randombytes() (and pqc_set_rng() with a NULL callback)
 * throughout, so that forks land while it is inside the RNG; each child
 * must still finish (a lock held across fork() would hang it, which the
 * child's alarm() turns into a failure).
 *
 * The statistical checks are not a test of randomness: they only catch a
 * generator that returns constant, repeated or unfilled output.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pqc/pqc.h"

#if !defined(_WIN32)
#include <pthread.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static int failures = 0;

#define CHECK(cond, ...)                                            \
    do {                                                            \
        if (!(cond)) {                                              \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);             \
            printf(__VA_ARGS__);                                    \
            printf("\n");                                           \
            failures++;                                             \
        }                                                           \
    } while (0)

/* ------------------------------------------------------------------ */
/* Arguments and output                                                 */
/* ------------------------------------------------------------------ */

static int all_equal(const uint8_t *p, size_t n, uint8_t v)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i] != v)
            return 0;
    return 1;
}

static void test_basic(void)
{
    uint8_t a[64], b[64];
    uint8_t *big;
    const size_t big_len = (size_t)1 << 20;   /* past every chunk size */
    size_t off;

    CHECK(pqc_randombytes(NULL, 0) == PQC_OK, "NULL, 0 must succeed");
    CHECK(pqc_randombytes(NULL, 1) == PQC_ERROR_INVALID_ARGUMENT,
          "NULL, 1 must be rejected");

    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    CHECK(pqc_randombytes(a, sizeof a) == PQC_OK, "64-byte draw");
    CHECK(pqc_randombytes(b, sizeof b) == PQC_OK, "64-byte draw");
    CHECK(memcmp(a, b, sizeof a) != 0, "two draws are identical");
    CHECK(!all_equal(a, sizeof a, 0), "draw left the buffer zero");

    /* Lengths around the 256-byte getentropy() limit. */
    {
        static const size_t lens[] = { 1, 255, 256, 257, 511, 512, 513 };
        size_t i;
        for (i = 0; i < sizeof lens / sizeof lens[0]; i++) {
            uint8_t buf[600];
            memset(buf, 0, sizeof buf);
            CHECK(pqc_randombytes(buf, lens[i]) == PQC_OK,
                  "draw of %u bytes", (unsigned)lens[i]);
            CHECK(all_equal(buf + lens[i], sizeof buf - lens[i], 0),
                  "draw of %u bytes wrote past its end", (unsigned)lens[i]);
            if (lens[i] >= 32)
                CHECK(!all_equal(buf + lens[i] - 32, 32, 0),
                      "last 32 bytes of a %u-byte draw are zero",
                      (unsigned)lens[i]);
        }
    }

    /* A large draw must be filled to the end, not cut short. */
    big = (uint8_t *)calloc(1, big_len);
    CHECK(big != NULL, "allocation");
    if (big) {
        CHECK(pqc_randombytes(big, big_len) == PQC_OK, "1 MiB draw");
        for (off = 0; off < big_len; off += 4096)
            CHECK(!all_equal(big + off, 64, 0),
                  "1 MiB draw: block at %u is zero", (unsigned)off);
        free(big);
    }
}

/* ------------------------------------------------------------------ */
/* pqc_set_rng                                                          */
/* ------------------------------------------------------------------ */

struct counter_rng {
    unsigned calls;
    uint8_t next;
};

static pqc_status_t counter_cb(uint8_t *buf, size_t len, void *ctx)
{
    struct counter_rng *c = (struct counter_rng *)ctx;
    size_t i;
    c->calls++;
    for (i = 0; i < len; i++)
        buf[i] = c->next++;
    return PQC_OK;
}

static pqc_status_t failing_cb(uint8_t *buf, size_t len, void *ctx)
{
    (void)buf; (void)len; (void)ctx;
    return PQC_ERROR_RNG_FAILED;
}

static void test_override(void)
{
    struct counter_rng c = { 0, 7 };
    uint8_t buf[4], pk[1184 + 32], sk[2432 + 32];
    PQC_KEM *kem;

    CHECK(pqc_set_rng(counter_cb, &c) == PQC_OK, "set_rng");
    CHECK(pqc_randombytes(buf, sizeof buf) == PQC_OK, "custom draw");
    CHECK(c.calls == 1 && buf[0] == 7 && buf[3] == 10,
          "custom callback not used, or not given its context");

    /* A failing generator must fail key generation, and the dispatcher
     * must leave no partial secret key behind. */
    CHECK(pqc_set_rng(failing_cb, NULL) == PQC_OK, "set_rng");
    kem = pqc_kem_new(PQC_KEM_ML_KEM_768);
    CHECK(kem != NULL, "ML-KEM-768");
    if (kem) {
        memset(sk, 0xEE, sizeof sk);
        CHECK(pqc_kem_keygen(kem, pk, sk) == PQC_ERROR_RNG_FAILED,
              "keygen with a failing RNG must report PQC_ERROR_RNG_FAILED");
        CHECK(all_equal(sk, pqc_kem_secret_key_size(kem), 0),
              "failed keygen left data in the secret-key buffer");
        pqc_kem_free(kem);
    }

    CHECK(pqc_set_rng(NULL, NULL) == PQC_OK, "restore");
    c.calls = 0;
    CHECK(pqc_randombytes(buf, sizeof buf) == PQC_OK, "OS draw");
    CHECK(c.calls == 0, "callback still used after pqc_set_rng(NULL)");
}

/* ------------------------------------------------------------------ */
/* fork()                                                               */
/* ------------------------------------------------------------------ */

#if !defined(_WIN32)

#define FORKS        64
#define DRAW_BYTES   32

/* What each process reports: a fresh draw and the start of a fresh
 * ML-KEM-768 public key (the part derived from the secret, not rho). */
struct sample {
    uint8_t draw[DRAW_BYTES];
    uint8_t pk[32];
};

static int sample_now(struct sample *s)
{
    uint8_t pk[1184], sk[2400];
    PQC_KEM *kem = pqc_kem_new(PQC_KEM_ML_KEM_768);
    int ok = kem != NULL &&
             pqc_randombytes(s->draw, sizeof s->draw) == PQC_OK &&
             pqc_kem_keygen(kem, pk, sk) == PQC_OK;
    if (ok)
        memcpy(s->pk, pk, sizeof s->pk);
    pqc_kem_free(kem);
    return ok;
}

static volatile int stop_hammer;

static void *hammer(void *arg)
{
    uint8_t buf[48];
    unsigned long n = 0;
    (void)arg;
    while (!stop_hammer) {
        (void)pqc_randombytes(buf, sizeof buf);
        if ((++n & 63) == 0)
            (void)pqc_set_rng(NULL, NULL);
    }
    return NULL;
}

static int write_all(int fd, const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    while (n > 0) {
        ssize_t w = write(fd, b, n);
        if (w <= 0)
            return 0;
        b += w;
        n -= (size_t)w;
    }
    return 1;
}

static int read_all(int fd, void *p, size_t n)
{
    uint8_t *b = (uint8_t *)p;
    while (n > 0) {
        ssize_t r = read(fd, b, n);
        if (r <= 0)
            return 0;
        b += r;
        n -= (size_t)r;
    }
    return 1;
}

static void test_fork(void)
{
    struct sample samples[2 * FORKS];
    size_t nsamples = 0, i, j;
    pthread_t thr;
    int f;

    /* Use the RNG before forking, so any state it kept would be shared. */
    {
        struct sample warm;
        CHECK(sample_now(&warm), "pre-fork sample");
    }

    stop_hammer = 0;
    CHECK(pthread_create(&thr, NULL, hammer, NULL) == 0, "pthread_create");

    for (f = 0; f < FORKS; f++) {
        int fds[2];
        pid_t pid;
        int status;

        if (pipe(fds) != 0) {
            CHECK(0, "pipe");
            break;
        }
        pid = fork();
        if (pid < 0) {
            CHECK(0, "fork");
            close(fds[0]);
            close(fds[1]);
            break;
        }
        if (pid == 0) {
            /* Child: if the RNG hangs (a lock held across fork), die. */
            struct sample s;
            close(fds[0]);
            alarm(20);
            if (!sample_now(&s) || !write_all(fds[1], &s, sizeof s))
                _exit(2);
            _exit(0);
        }

        close(fds[1]);
        CHECK(sample_now(&samples[nsamples]), "parent sample");
        nsamples++;
        if (read_all(fds[0], &samples[nsamples], sizeof samples[0]))
            nsamples++;
        else
            CHECK(0, "child %d sent no sample", f);
        close(fds[0]);

        if (waitpid(pid, &status, 0) != pid)
            CHECK(0, "waitpid");
        else if (WIFSIGNALED(status))
            CHECK(0, "child %d killed by signal %d (SIGALRM = %d: hung in "
                  "the RNG)", f, WTERMSIG(status), SIGALRM);
        else
            CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "child %d failed", f);
    }

    stop_hammer = 1;
    pthread_join(thr, NULL);

    CHECK(nsamples == 2 * FORKS, "only %u of %u samples", (unsigned)nsamples,
          (unsigned)(2 * FORKS));
    for (i = 0; i < nsamples; i++) {
        for (j = i + 1; j < nsamples; j++) {
            CHECK(memcmp(samples[i].draw, samples[j].draw, DRAW_BYTES) != 0,
                  "samples %u and %u drew the same random bytes",
                  (unsigned)i, (unsigned)j);
            CHECK(memcmp(samples[i].pk, samples[j].pk, 32) != 0,
                  "samples %u and %u generated the same ML-KEM key",
                  (unsigned)i, (unsigned)j);
        }
    }
    printf("fork: %u samples from %d forks, all distinct\n",
           (unsigned)nsamples, FORKS);
}

#endif /* !_WIN32 */

int main(void)
{
    test_basic();
    test_override();
#if !defined(_WIN32)
    test_fork();
#else
    printf("fork: not applicable on Windows\n");
#endif
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("test_rng: all passed\n");
    return 0;
}
