/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Example: LMS signing with the secret key kept in a file, using the
 * reserve-then-sign API (docs/stateful-signatures.md).
 *
 *   stateful_sign_file keygen <key-file> <public-key-file>
 *   stateful_sign_file sign   <key-file> <message-file> <signature-file>
 *   stateful_sign_file verify <public-key-file> <message-file> <signature-file>
 *   stateful_sign_file --self-test     (in the current directory)
 *
 * The key file is replaced atomically and durably on every write:
 *   1. write the new key to "<key-file>.tmp";
 *   2. flush it to the disk (fsync / FlushFileBuffers);
 *   3. rename it over <key-file> (atomic on POSIX and NTFS);
 *   4. on POSIX, fsync the directory so that the rename itself is durable.
 * A crash at any point leaves either the old key or the new one, never a
 * mix, and the library only signs once the callback has returned 0.
 *
 * A lock on "<key-file>.lock" keeps a second process from loading the
 * same key while this one holds it: two signers with copies of one key
 * would reuse one-time keys.
 *
 * Built and run by ctest as test_sig_stateful_example (tests/CMakeLists.txt).
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "pqc/pqc.h"

#define ALGORITHM PQC_SIG_LMS_SHA256_H10

/* ------------------------------------------------------------------ */
/* Files                                                                */
/* ------------------------------------------------------------------ */

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    long n;

    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 &&
        fseek(f, 0, SEEK_SET) == 0) {
        buf = (uint8_t *)malloc(n > 0 ? (size_t)n : 1);
        if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
            free(buf);
            buf = NULL;
        }
        *len = (size_t)n;
    }
    fclose(f);
    return buf;
}

/* Plain write, for public keys and signatures. */
static int write_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    int ok;
    if (!f) return -1;
    ok = fwrite(data, 1, len, f) == len;
    return (fclose(f) == 0 && ok) ? 0 : -1;
}

static char *concat(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    char *s = (char *)malloc(la + lb + 1);
    if (!s) return NULL;
    memcpy(s, a, la);
    memcpy(s + la, b, lb + 1);
    return s;
}

/*
 * Replace path with data, atomically and durably. Returns 0 only once the
 * new contents are on the disk.
 */
static int write_file_durable(const char *path, const uint8_t *data,
                              size_t len)
{
    char *tmp = concat(path, ".tmp");
    int rc = -1;

    if (!tmp) return -1;
#ifdef _WIN32
    {
        HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                               NULL);
        DWORD written = 0;
        int ok;
        if (h == INVALID_HANDLE_VALUE) goto out;
        ok = (uint64_t)len <= 0xFFFFFFFFu &&
             WriteFile(h, data, (DWORD)len, &written, NULL) &&
             written == (DWORD)len &&
             FlushFileBuffers(h);
        if (!CloseHandle(h) || !ok) goto out;
        /* MOVEFILE_WRITE_THROUGH: returns once the rename is on disk. */
        if (!MoveFileExA(tmp, path,
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            goto out;
        rc = 0;
    }
#else
    {
        int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        size_t off = 0;
        char *dir, *slash;
        int ok = 1;

        if (fd < 0) goto out;
        while (ok && off < len) {
            ssize_t n = write(fd, data + off, len - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) ok = 0;
            else off += (size_t)n;
        }
        if (ok && fsync(fd) != 0) ok = 0;
        if (close(fd) != 0) ok = 0;
        if (!ok) goto out;
        if (rename(tmp, path) != 0) goto out;

        /* Make the rename durable: fsync the containing directory. */
        dir = (char *)malloc(strlen(path) + 2);
        if (!dir) goto out;
        memcpy(dir, path, strlen(path) + 1);
        slash = strrchr(dir, '/');
        if (slash == dir) slash[1] = '\0';          /* "/key" -> "/" */
        else if (slash) *slash = '\0';              /* "a/key" -> "a" */
        else memcpy(dir, ".", 2);                   /* "key" -> "." */
        fd = open(dir, O_RDONLY);
        free(dir);
        if (fd < 0) goto out;
        ok = fsync(fd) == 0;
        close(fd);
        if (!ok) goto out;
        rc = 0;
    }
#endif
out:
    free(tmp);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Lock: one process per key file                                       */
/* ------------------------------------------------------------------ */

#ifdef _WIN32
typedef HANDLE key_lock_t;
#define NO_LOCK INVALID_HANDLE_VALUE
#else
typedef int key_lock_t;
#define NO_LOCK (-1)
#endif

static key_lock_t lock_key(const char *key_path)
{
    char *lock_path = concat(key_path, ".lock");
    key_lock_t l = NO_LOCK;

    if (!lock_path) return NO_LOCK;
#ifdef _WIN32
    /* No sharing: a second open fails while this handle is held. */
    l = CreateFileA(lock_path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
#else
    /*
     * fcntl() locks belong to the process: they keep other processes out,
     * not other threads of this one, and closing any descriptor of the
     * lock file releases them. Open the lock file only here.
     */
    l = open(lock_path, O_RDWR | O_CREAT, 0600);
    if (l >= 0) {
        struct flock fl;
        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        if (fcntl(l, F_SETLK, &fl) != 0) {
            close(l);
            l = NO_LOCK;
        }
    }
#endif
    free(lock_path);
    return l;
}

static void unlock_key(key_lock_t l)
{
#ifdef _WIN32
    if (l != NO_LOCK) CloseHandle(l);
#else
    if (l != NO_LOCK) close(l);   /* releases the fcntl lock */
#endif
}

/* ------------------------------------------------------------------ */
/* The persist callback                                                 */
/* ------------------------------------------------------------------ */

static int persist_to_file(void *user_data, const uint8_t *secret_key,
                           size_t secret_key_len)
{
    const char *key_path = (const char *)user_data;
    return write_file_durable(key_path, secret_key, secret_key_len);
}

/* ------------------------------------------------------------------ */
/* Commands                                                             */
/* ------------------------------------------------------------------ */

static int cmd_keygen(const char *key_path, const char *pub_path)
{
    PQC_SIG *sig = pqc_sig_new(ALGORITHM);
    uint8_t *pk, *sk;
    int rc = 1;

    if (!sig) { fprintf(stderr, "%s not available\n", ALGORITHM); return 1; }
    pk = (uint8_t *)malloc(pqc_sig_public_key_size(sig));
    sk = (uint8_t *)malloc(pqc_sig_secret_key_size(sig));
    if (pk && sk && pqc_sig_keygen(sig, pk, sk) == PQC_OK &&
        /* Store the secret key durably before anything can sign with it. */
        write_file_durable(key_path, sk, pqc_sig_secret_key_size(sig)) == 0 &&
        write_file(pub_path, pk, pqc_sig_public_key_size(sig)) == 0)
        rc = 0;
    else
        fprintf(stderr, "keygen failed\n");
    if (sk) pqc_memzero(sk, pqc_sig_secret_key_size(sig));
    free(sk);
    free(pk);
    pqc_sig_free(sig);
    return rc;
}

/*
 * Sign each of n messages with the key in key_path, reserving `batch`
 * indices per write. On success, sig_out[i] / sig_len[i] hold the
 * signatures (allocated).
 */
static int sign_messages(const char *key_path, uint64_t batch,
                         const uint8_t *const *msgs, const size_t *msg_lens,
                         size_t n, uint8_t **sig_out, size_t *sig_len)
{
    key_lock_t lock = lock_key(key_path);
    PQC_SIG_STATEFUL *ctx = NULL;
    uint8_t *sk = NULL;
    size_t sk_len = 0, i;
    pqc_status_t st;
    int rc = 1;

    if (lock == NO_LOCK) {
        fprintf(stderr, "%s is in use by another process\n", key_path);
        return 1;
    }
    sk = read_file(key_path, &sk_len);
    if (!sk) {
        fprintf(stderr, "cannot read %s\n", key_path);
        goto out;
    }
    st = pqc_sig_stateful_new(&ctx, ALGORITHM, sk, sk_len,
                              persist_to_file, (void *)key_path, batch);
    pqc_memzero(sk, sk_len);
    free(sk);
    if (st != PQC_OK) {
        fprintf(stderr, "cannot load key: %s\n", pqc_status_string(st));
        goto out;
    }

    for (i = 0; i < n; i++) {
        size_t max = pqc_sig_max_signature_size(pqc_sig_stateful_sig(ctx));
        sig_out[i] = (uint8_t *)malloc(max);
        if (!sig_out[i]) goto out;
        st = pqc_sig_stateful_sign(ctx, sig_out[i], &sig_len[i],
                                   msgs[i], msg_lens[i]);
        if (st != PQC_OK) {
            /* PQC_ERROR_STATE_PERSIST_FAILED: the key file could not be
             * updated, and nothing was signed. Retrying is safe. */
            fprintf(stderr, "sign failed: %s\n", pqc_status_string(st));
            free(sig_out[i]);
            sig_out[i] = NULL;
            goto out;
        }
    }
    printf("signed %u message(s); %llu signature(s) left\n", (unsigned)n,
           (unsigned long long)pqc_sig_stateful_remaining(ctx));
    rc = 0;
out:
    /* Reserved but unused indices are lost here; the file is already
     * past them, so they can never be reused. */
    pqc_sig_stateful_free(ctx);
    unlock_key(lock);
    return rc;
}

static int cmd_sign(const char *key_path, const char *msg_path,
                    const char *sig_path)
{
    size_t msg_len = 0, sig_len = 0;
    uint8_t *msg = read_file(msg_path, &msg_len);
    uint8_t *sig = NULL;
    const uint8_t *msgs[1];
    int rc;

    if (!msg) { fprintf(stderr, "cannot read %s\n", msg_path); return 1; }
    msgs[0] = msg;
    /* One signature per run: reserve exactly one, so none are wasted. */
    rc = sign_messages(key_path, 1, msgs, &msg_len, 1, &sig, &sig_len);
    if (rc == 0 && write_file(sig_path, sig, sig_len) != 0) rc = 1;
    free(sig);
    free(msg);
    return rc;
}

static int cmd_verify(const char *pub_path, const char *msg_path,
                      const char *sig_path)
{
    PQC_SIG *sig = pqc_sig_new(ALGORITHM);
    size_t pk_len = 0, msg_len = 0, sig_len = 0;
    uint8_t *pk = read_file(pub_path, &pk_len);
    uint8_t *msg = read_file(msg_path, &msg_len);
    uint8_t *s = read_file(sig_path, &sig_len);
    int rc = 1;

    if (sig && pk && msg && s && pk_len == pqc_sig_public_key_size(sig) &&
        pqc_sig_verify(sig, msg, msg_len, s, sig_len, pk) == PQC_OK) {
        printf("signature OK\n");
        rc = 0;
    } else {
        printf("signature INVALID\n");
    }
    free(s);
    free(msg);
    free(pk);
    pqc_sig_free(sig);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Self-test (run by ctest)                                             */
/* ------------------------------------------------------------------ */

static uint32_t sig_index(const uint8_t *sig)
{
    /* LMS signatures start with q, big-endian (RFC 8554 Section 5.4). */
    return ((uint32_t)sig[0] << 24) | ((uint32_t)sig[1] << 16) |
           ((uint32_t)sig[2] << 8) | (uint32_t)sig[3];
}

static uint64_t stored_remaining(const char *key_path)
{
    PQC_SIG *sig = pqc_sig_new(ALGORITHM);
    size_t len = 0;
    uint8_t *sk = read_file(key_path, &len);
    uint64_t rem = 0;
    if (!sig || !sk || pqc_sig_signatures_remaining(sig, sk, &rem) != PQC_OK)
        rem = (uint64_t)-1;
    if (sk) pqc_memzero(sk, len);
    free(sk);
    pqc_sig_free(sig);
    return rem;
}

static int self_test(void)
{
    static const char key[] = "example.key", pub[] = "example.pub";
    static const uint8_t m1[] = "first run", m2[] = "second run";
    const uint8_t *msgs[2];
    size_t lens[2], sig_lens[2] = {0, 0};
    uint8_t *sigs[2] = {NULL, NULL};
    uint8_t *again[1] = {NULL};
    size_t again_len[1] = {0};
    PQC_SIG *sig = pqc_sig_new(ALGORITHM);
    size_t pk_len = 0;
    uint8_t *pk = NULL;
    key_lock_t held;
    int ok = 1;

    if (!sig) {
        printf("SKIP: %s not in this build\n", ALGORITHM);
        return 77;
    }
    remove(key);
    if (cmd_keygen(key, pub) != 0) { pqc_sig_free(sig); return 1; }
    pk = read_file(pub, &pk_len);
    ok &= pk != NULL && stored_remaining(key) == 1024;

    /* Run 1: reserve 4 at a time, sign two messages. */
    msgs[0] = m1; lens[0] = sizeof(m1);
    msgs[1] = m2; lens[1] = sizeof(m2);
    ok &= sign_messages(key, 4, msgs, lens, 2, sigs, sig_lens) == 0;
    ok &= sigs[0] && sigs[1] && sig_index(sigs[0]) == 0 &&
          sig_index(sigs[1]) == 1;
    /* The file holds index 4: [0, 4) was reserved before signing. */
    ok &= stored_remaining(key) == 1020;

    /* Run 2, a new "process": starts at 4, never at 2 or 3. */
    if (ok) {
        ok &= sign_messages(key, 4, msgs, lens, 1, again, again_len) == 0;
        ok &= again[0] && sig_index(again[0]) == 4;
        ok &= stored_remaining(key) == 1016;
    }

    /* While one signer holds the key, another cannot take it. */
    held = lock_key(key);
    ok &= held != NO_LOCK;
    if (held != NO_LOCK) {
#ifdef _WIN32
        key_lock_t second = lock_key(key);
        ok &= second == NO_LOCK;
        unlock_key(second);
#else
        /*
         * fcntl() locks only exclude other processes: ask a child. It
         * answers through a pipe rather than its exit status, which tools
         * such as Valgrind may replace with their own.
         */
        int fds[2], status = 0;
        char answer = 0;
        pid_t pid = -1;
        if (pipe(fds) == 0) {
            pid = fork();
            if (pid == 0) {
                char refused = lock_key(key) == NO_LOCK ? 'y' : 'n';
                close(fds[0]);
                if (write(fds[1], &refused, 1) != 1) _exit(1);
                _exit(0);
            }
            close(fds[1]);
            if (pid > 0 && read(fds[0], &answer, 1) != 1) answer = 0;
            close(fds[0]);
            if (pid > 0) (void)waitpid(pid, &status, 0);
        }
        ok &= pid > 0 && answer == 'y';
#endif
        unlock_key(held);
    }

    if (ok && pk) {
        ok &= pqc_sig_verify(sig, m1, sizeof(m1), sigs[0], sig_lens[0],
                             pk) == PQC_OK;
        ok &= pqc_sig_verify(sig, m2, sizeof(m2), sigs[1], sig_lens[1],
                             pk) == PQC_OK;
        ok &= pqc_sig_verify(sig, m1, sizeof(m1), again[0], again_len[0],
                             pk) == PQC_OK;
    }

    free(sigs[0]);
    free(sigs[1]);
    free(again[0]);
    free(pk);
    pqc_sig_free(sig);
    remove(key);
    remove(pub);
    {
        char *lock_path = concat(key, ".lock");
        if (lock_path) { remove(lock_path); free(lock_path); }
    }
    printf("self-test %s\n", ok ? "passed" : "FAILED");
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (pqc_init() != PQC_OK) return 1;
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0)
        return self_test();
    if (argc == 4 && strcmp(argv[1], "keygen") == 0)
        return cmd_keygen(argv[2], argv[3]);
    if (argc == 5 && strcmp(argv[1], "sign") == 0)
        return cmd_sign(argv[2], argv[3], argv[4]);
    if (argc == 5 && strcmp(argv[1], "verify") == 0)
        return cmd_verify(argv[2], argv[3], argv[4]);
    fprintf(stderr,
            "usage: %s keygen <key> <pub>\n"
            "       %s sign <key> <message> <signature>\n"
            "       %s verify <pub> <message> <signature>\n"
            "       %s --self-test\n",
            argv[0], argv[0], argv[0], argv[0]);
    return 2;
}
