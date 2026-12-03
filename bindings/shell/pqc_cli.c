/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Command-line interface for libpqc.
 *
 * Usage:
 *   pqc-cli version
 *   pqc-cli algorithms [--kem | --sig]
 *   pqc-cli keygen <algorithm> --pk <file> --sk <file>
 *   pqc-cli encaps <algorithm> --pk <file> --ct <file> --ss <file>
 *   pqc-cli decaps <algorithm> --sk <file> --ct <file> --ss <file>
 *   pqc-cli sign   <algorithm> --sk <file> --msg <file> --sig <file>
 *   pqc-cli verify <algorithm> --pk <file> --msg <file> --sig <file>
 *
 * Exit status: 0 on success (for verify: the signature is valid), 1 on
 * any error or an invalid signature.
 *
 * Stateful signatures (LMS, XMSS): `sign` rewrites the --sk file with the
 * advanced key before it writes the signature, and writes no signature
 * if the key cannot be saved. Never sign from a copy of an older key file:
 * reusing a key state reuses a one-time key.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <pqc/pqc.h>

/* -------------------------------------------------------------------------- */
/* File I/O helpers                                                            */
/* -------------------------------------------------------------------------- */

/*
 * Open `path` for writing, creating or truncating it. Secret files (secret
 * keys, shared secrets) are created readable by the owner only (0600) on
 * POSIX, and an existing file is narrowed to 0600 before anything is
 * written to it; other files are created 0644. Both are further limited by
 * the umask. Windows files inherit the ACL of their directory.
 */
static FILE *open_for_write(const char *path, int secret) {
#ifdef _WIN32
    (void)secret;
    return fopen(path, "wb");
#else
    mode_t mode = secret ? (S_IRUSR | S_IWUSR)
                         : (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    FILE *f;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0)
        return NULL;
    if (secret && fchmod(fd, S_IRUSR | S_IWUSR) != 0) {
        close(fd);
        return NULL;
    }
    f = fdopen(fd, "wb");
    if (!f)
        close(fd);
    return f;
#endif
}

static int write_file(const char *path, const uint8_t *data, size_t len,
                      int secret) {
    FILE *f = open_for_write(path, secret);
    if (!f) {
        fprintf(stderr, "Error: cannot open '%s' for writing\n", path);
        return -1;
    }
    if (len && fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "Error: write to '%s' failed\n", path);
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        fprintf(stderr, "Error: write to '%s' failed\n", path);
        return -1;
    }
    return 0;
}

/*
 * Replace `path` with `data`: write a temporary file next to it, then
 * rename it over the original, so an interrupted write cannot leave a
 * truncated key behind.
 */
static int replace_file(const char *path, const uint8_t *data, size_t len,
                        int secret) {
    size_t n = strlen(path);
    char *tmp = (char *)malloc(n + 5);
    int ret = -1;
    if (!tmp) {
        fprintf(stderr, "Error: out of memory\n");
        return -1;
    }
    memcpy(tmp, path, n);
    memcpy(tmp + n, ".tmp", 5);
    if (write_file(tmp, data, len, secret) == 0) {
        if (rename(tmp, path) == 0) {
            ret = 0;
        } else if (remove(path) == 0 && rename(tmp, path) == 0) {
            /* Windows: rename() does not replace an existing file. */
            ret = 0;
        } else {
            fprintf(stderr, "Error: cannot replace '%s'\n", path);
            remove(tmp);
        }
    }
    free(tmp);
    return ret;
}

/* Read a whole file. The buffer is never NULL on success, even if empty. */
static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    long sz;
    uint8_t *buf;

    if (!f) {
        fprintf(stderr, "Error: cannot open '%s' for reading\n", path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0 || (sz = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fprintf(stderr, "Error: cannot read '%s'\n", path);
        fclose(f);
        return NULL;
    }
    buf = (uint8_t *)malloc(sz > 0 ? (size_t)sz : 1);
    if (!buf) {
        fprintf(stderr, "Error: out of memory reading '%s'\n", path);
        fclose(f);
        return NULL;
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        fprintf(stderr, "Error: read from '%s' failed\n", path);
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

/* Read a file that must be exactly `want` bytes (a key or ciphertext). */
static uint8_t *read_exact(const char *path, size_t want, const char *what) {
    size_t len = 0;
    uint8_t *buf = read_file(path, &len);
    if (buf && len != want) {
        fprintf(stderr, "Error: '%s' is %zu bytes; a %s must be %zu bytes\n",
                path, len, what, want);
        pqc_memzero(buf, len);
        free(buf);
        return NULL;
    }
    return buf;
}

/* Zeroize and free a buffer that held secret material. */
static void free_secret(uint8_t *buf, size_t len) {
    if (buf) {
        pqc_memzero(buf, len);
        free(buf);
    }
}

/* -------------------------------------------------------------------------- */
/* Argument parsing helper                                                     */
/* -------------------------------------------------------------------------- */

static const char *find_arg(int argc, char **argv, const char *flag) {
    for (int i = 0; i < argc - 1; i++) {
        if (strcmp(argv[i], flag) == 0) {
            return argv[i + 1];
        }
    }
    return NULL;
}

static int has_flag(int argc, char **argv, const char *flag) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], flag) == 0) {
            return 1;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Commands                                                                    */
/* -------------------------------------------------------------------------- */

static int cmd_version(void) {
    printf("libpqc-dyber %s\n", pqc_version());
    return 0;
}

/*
 * Without options: both lists, with headings. With --kem or --sig: that
 * list only, one bare name per line, for scripts.
 */
static int cmd_algorithms(int argc, char **argv) {
    int kem_only = has_flag(argc, argv, "--kem");
    int sig_only = has_flag(argc, argv, "--sig");
    int count, i;

    if (kem_only && sig_only) {
        fprintf(stderr, "Error: give at most one of --kem and --sig\n");
        return 1;
    }
    if (kem_only || sig_only) {
        count = kem_only ? pqc_kem_algorithm_count() : pqc_sig_algorithm_count();
        for (i = 0; i < count; i++) {
            printf("%s\n", kem_only ? pqc_kem_algorithm_name(i)
                                    : pqc_sig_algorithm_name(i));
        }
        return 0;
    }

    printf("KEM algorithms:\n");
    count = pqc_kem_algorithm_count();
    for (i = 0; i < count; i++) {
        printf("  %s\n", pqc_kem_algorithm_name(i));
    }

    printf("\nSignature algorithms:\n");
    count = pqc_sig_algorithm_count();
    for (i = 0; i < count; i++) {
        printf("  %s\n", pqc_sig_algorithm_name(i));
    }

    return 0;
}

static int cmd_keygen(const char *algorithm, int argc, char **argv) {
    const char *pk_path = find_arg(argc, argv, "--pk");
    const char *sk_path = find_arg(argc, argv, "--sk");
    size_t pk_size, sk_size;
    uint8_t *pk, *sk;
    pqc_status_t rc;
    const char *kind;
    int ret = 0;

    if (!pk_path || !sk_path) {
        fprintf(stderr, "Usage: pqc-cli keygen <algorithm> --pk <file> --sk <file>\n");
        return 1;
    }

    /* Try KEM first, then signature */
    PQC_KEM *kem = pqc_kem_new(algorithm);
    PQC_SIG *sig = kem ? NULL : pqc_sig_new(algorithm);
    if (!kem && !sig) {
        fprintf(stderr, "Error: unknown algorithm '%s'\n", algorithm);
        return 1;
    }
    if (kem) {
        pk_size = pqc_kem_public_key_size(kem);
        sk_size = pqc_kem_secret_key_size(kem);
        kind = "KEM";
    } else {
        pk_size = pqc_sig_public_key_size(sig);
        sk_size = pqc_sig_secret_key_size(sig);
        kind = "Signature";
    }
    pk = (uint8_t *)malloc(pk_size);
    sk = (uint8_t *)malloc(sk_size);
    if (!pk || !sk) {
        rc = PQC_ERROR_ALLOC;
    } else {
        rc = kem ? pqc_kem_keygen(kem, pk, sk) : pqc_sig_keygen(sig, pk, sk);
    }
    if (rc != PQC_OK) {
        fprintf(stderr, "Error: keygen failed: %s\n", pqc_status_string(rc));
        ret = 1;
    } else {
        if (write_file(pk_path, pk, pk_size, 0) < 0) ret = 1;
        if (write_file(sk_path, sk, sk_size, 1) < 0) ret = 1;
        if (ret == 0) {
            printf("%s keypair generated (%s)\n", kind, algorithm);
            printf("  Public key:  %s (%zu bytes)\n", pk_path, pk_size);
            printf("  Secret key:  %s (%zu bytes)\n", sk_path, sk_size);
        }
    }

    free(pk);
    free_secret(sk, sk_size);
    pqc_kem_free(kem);
    pqc_sig_free(sig);
    return ret;
}

static int cmd_encaps(const char *algorithm, int argc, char **argv) {
    const char *pk_path = find_arg(argc, argv, "--pk");
    const char *ct_path = find_arg(argc, argv, "--ct");
    const char *ss_path = find_arg(argc, argv, "--ss");
    if (!pk_path || !ct_path || !ss_path) {
        fprintf(stderr, "Usage: pqc-cli encaps <algorithm> --pk <file> --ct <file> --ss <file>\n");
        return 1;
    }

    PQC_KEM *kem = pqc_kem_new(algorithm);
    if (!kem) {
        fprintf(stderr, "Error: unsupported KEM algorithm '%s'\n", algorithm);
        return 1;
    }

    uint8_t *pk = read_exact(pk_path, pqc_kem_public_key_size(kem), "public key");
    if (!pk) { pqc_kem_free(kem); return 1; }

    size_t ct_size = pqc_kem_ciphertext_size(kem);
    size_t ss_size = pqc_kem_shared_secret_size(kem);
    uint8_t *ct = (uint8_t *)malloc(ct_size);
    uint8_t *ss = (uint8_t *)malloc(ss_size);

    pqc_status_t rc = (ct && ss) ? pqc_kem_encaps(kem, ct, ss, pk) : PQC_ERROR_ALLOC;
    int ret = 0;
    if (rc != PQC_OK) {
        fprintf(stderr, "Error: encaps failed: %s\n", pqc_status_string(rc));
        ret = 1;
    } else {
        if (write_file(ct_path, ct, ct_size, 0) < 0) ret = 1;
        if (write_file(ss_path, ss, ss_size, 1) < 0) ret = 1;
        if (ret == 0) {
            printf("Encapsulation complete (%s)\n", algorithm);
            printf("  Ciphertext:    %s (%zu bytes)\n", ct_path, ct_size);
            printf("  Shared secret: %s (%zu bytes)\n", ss_path, ss_size);
        }
    }

    free(pk); free(ct); free_secret(ss, ss_size); pqc_kem_free(kem);
    return ret;
}

static int cmd_decaps(const char *algorithm, int argc, char **argv) {
    const char *sk_path = find_arg(argc, argv, "--sk");
    const char *ct_path = find_arg(argc, argv, "--ct");
    const char *ss_path = find_arg(argc, argv, "--ss");
    if (!sk_path || !ct_path || !ss_path) {
        fprintf(stderr, "Usage: pqc-cli decaps <algorithm> --sk <file> --ct <file> --ss <file>\n");
        return 1;
    }

    PQC_KEM *kem = pqc_kem_new(algorithm);
    if (!kem) {
        fprintf(stderr, "Error: unsupported KEM algorithm '%s'\n", algorithm);
        return 1;
    }

    size_t sk_size = pqc_kem_secret_key_size(kem);
    uint8_t *sk = read_exact(sk_path, sk_size, "secret key");
    if (!sk) { pqc_kem_free(kem); return 1; }
    uint8_t *ct = read_exact(ct_path, pqc_kem_ciphertext_size(kem), "ciphertext");
    if (!ct) { free_secret(sk, sk_size); pqc_kem_free(kem); return 1; }

    size_t ss_size = pqc_kem_shared_secret_size(kem);
    uint8_t *ss = (uint8_t *)malloc(ss_size);

    pqc_status_t rc = ss ? pqc_kem_decaps(kem, ss, ct, sk) : PQC_ERROR_ALLOC;
    int ret = 0;
    if (rc != PQC_OK) {
        fprintf(stderr, "Error: decaps failed: %s\n", pqc_status_string(rc));
        ret = 1;
    } else if (write_file(ss_path, ss, ss_size, 1) < 0) {
        ret = 1;
    } else {
        printf("Decapsulation complete (%s)\n", algorithm);
        printf("  Shared secret: %s (%zu bytes)\n", ss_path, ss_size);
    }

    free_secret(sk, sk_size); free(ct); free_secret(ss, ss_size); pqc_kem_free(kem);
    return ret;
}

static int cmd_sign(const char *algorithm, int argc, char **argv) {
    const char *sk_path  = find_arg(argc, argv, "--sk");
    const char *msg_path = find_arg(argc, argv, "--msg");
    const char *sig_path = find_arg(argc, argv, "--sig");
    if (!sk_path || !msg_path || !sig_path) {
        fprintf(stderr, "Usage: pqc-cli sign <algorithm> --sk <file> --msg <file> --sig <file>\n");
        return 1;
    }

    PQC_SIG *sig = pqc_sig_new(algorithm);
    if (!sig) {
        fprintf(stderr, "Error: unsupported signature algorithm '%s'\n", algorithm);
        return 1;
    }

    size_t sk_size = pqc_sig_secret_key_size(sig);
    size_t msg_len = 0;
    uint8_t *sk = read_exact(sk_path, sk_size, "secret key");
    if (!sk) { pqc_sig_free(sig); return 1; }
    uint8_t *msg = read_file(msg_path, &msg_len);
    if (!msg) { free_secret(sk, sk_size); pqc_sig_free(sig); return 1; }

    int stateful = pqc_sig_is_stateful(sig);
    size_t max_sig_size = pqc_sig_max_signature_size(sig);
    uint8_t *sig_buf = (uint8_t *)malloc(max_sig_size);
    size_t sig_len = max_sig_size;
    pqc_status_t rc;

    if (!sig_buf)
        rc = PQC_ERROR_ALLOC;
    else if (stateful)
        rc = pqc_sig_sign_stateful(sig, sig_buf, &sig_len, msg, msg_len, sk);
    else
        rc = pqc_sig_sign(sig, sig_buf, &sig_len, msg, msg_len, sk);

    int ret = 0;
    if (rc != PQC_OK) {
        fprintf(stderr, "Error: sign failed: %s\n", pqc_status_string(rc));
        ret = 1;
    } else if (stateful && replace_file(sk_path, sk, sk_size, 1) < 0) {
        /* The key advanced but could not be saved: release no signature. */
        fprintf(stderr, "Error: could not save the updated secret key; "
                        "no signature written\n");
        ret = 1;
    } else if (write_file(sig_path, sig_buf, sig_len, 0) < 0) {
        ret = 1;
    } else {
        printf("Signature created (%s)\n", algorithm);
        printf("  Signature: %s (%zu bytes)\n", sig_path, sig_len);
        if (stateful)
            printf("  Secret key: %s updated (stateful scheme)\n", sk_path);
    }

    free_secret(sk, sk_size); free(msg); free(sig_buf); pqc_sig_free(sig);
    return ret;
}

static int cmd_verify(const char *algorithm, int argc, char **argv) {
    const char *pk_path  = find_arg(argc, argv, "--pk");
    const char *msg_path = find_arg(argc, argv, "--msg");
    const char *sig_path = find_arg(argc, argv, "--sig");
    if (!pk_path || !msg_path || !sig_path) {
        fprintf(stderr, "Usage: pqc-cli verify <algorithm> --pk <file> --msg <file> --sig <file>\n");
        return 1;
    }

    PQC_SIG *sig = pqc_sig_new(algorithm);
    if (!sig) {
        fprintf(stderr, "Error: unsupported signature algorithm '%s'\n", algorithm);
        return 1;
    }

    size_t msg_len = 0, sig_len = 0;
    uint8_t *pk = read_exact(pk_path, pqc_sig_public_key_size(sig), "public key");
    if (!pk) { pqc_sig_free(sig); return 1; }
    uint8_t *msg = read_file(msg_path, &msg_len);
    if (!msg) { free(pk); pqc_sig_free(sig); return 1; }
    uint8_t *sig_data = read_file(sig_path, &sig_len);
    if (!sig_data) { free(pk); free(msg); pqc_sig_free(sig); return 1; }

    pqc_status_t rc = pqc_sig_verify(sig, msg, msg_len, sig_data, sig_len, pk);
    if (rc == PQC_OK) {
        printf("Signature VALID (%s)\n", algorithm);
    } else {
        printf("Signature INVALID (%s): %s\n", algorithm, pqc_status_string(rc));
    }

    free(pk); free(msg); free(sig_data); pqc_sig_free(sig);
    return (rc == PQC_OK) ? 0 : 1;
}

/* -------------------------------------------------------------------------- */
/* Usage                                                                       */
/* -------------------------------------------------------------------------- */

static void print_usage(void) {
    fprintf(stderr,
        "Usage: pqc-cli <command> [options]\n"
        "\n"
        "Commands:\n"
        "  version                              Show library version\n"
        "  algorithms [--kem | --sig]           List available algorithms\n"
        "  keygen <alg> --pk <f> --sk <f>       Generate a keypair\n"
        "  encaps <alg> --pk <f> --ct <f> --ss <f>\n"
        "                                       KEM encapsulation\n"
        "  decaps <alg> --sk <f> --ct <f> --ss <f>\n"
        "                                       KEM decapsulation\n"
        "  sign   <alg> --sk <f> --msg <f> --sig <f>\n"
        "                                       Sign a message (for LMS/XMSS\n"
        "                                       this rewrites the --sk file)\n"
        "  verify <alg> --pk <f> --msg <f> --sig <f>\n"
        "                                       Verify a signature\n"
    );
}

/* -------------------------------------------------------------------------- */
/* Main                                                                        */
/* -------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    pqc_status_t init_rc = pqc_init();
    if (init_rc != PQC_OK) {
        fprintf(stderr, "Error: failed to initialize libpqc\n");
        return 1;
    }

    const char *cmd = argv[1];
    int ret = 0;

    if (strcmp(cmd, "version") == 0) {
        ret = cmd_version();
    } else if (strcmp(cmd, "algorithms") == 0) {
        ret = cmd_algorithms(argc, argv);
    } else if (strcmp(cmd, "keygen") == 0) {
        if (argc < 3) { fprintf(stderr, "Error: algorithm required\n"); ret = 1; }
        else ret = cmd_keygen(argv[2], argc, argv);
    } else if (strcmp(cmd, "encaps") == 0) {
        if (argc < 3) { fprintf(stderr, "Error: algorithm required\n"); ret = 1; }
        else ret = cmd_encaps(argv[2], argc, argv);
    } else if (strcmp(cmd, "decaps") == 0) {
        if (argc < 3) { fprintf(stderr, "Error: algorithm required\n"); ret = 1; }
        else ret = cmd_decaps(argv[2], argc, argv);
    } else if (strcmp(cmd, "sign") == 0) {
        if (argc < 3) { fprintf(stderr, "Error: algorithm required\n"); ret = 1; }
        else ret = cmd_sign(argv[2], argc, argv);
    } else if (strcmp(cmd, "verify") == 0) {
        if (argc < 3) { fprintf(stderr, "Error: algorithm required\n"); ret = 1; }
        else ret = cmd_verify(argv[2], argc, argv);
    } else if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        print_usage();
    } else {
        fprintf(stderr, "Error: unknown command '%s'\n", cmd);
        print_usage();
        ret = 1;
    }

    pqc_cleanup();
    return ret;
}
