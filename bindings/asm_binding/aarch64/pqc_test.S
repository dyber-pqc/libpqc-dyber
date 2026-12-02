/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Calling libpqc from AArch64 assembly (AAPCS64, ELF, GNU as).
 *
 * The same checks as ../x86_64/pqc_test.S: it drives the public C API
 * (include/pqc/ headers) directly and prints one TAP line per check. Build
 * and run it with `make -C bindings/asm_binding test`.
 *
 * Calling convention: arguments in x0-x7 (w0-w7 for 32-bit int); the
 * result in x0 (pqc_status_t and int in w0); x19-x28 are callee-saved;
 * x30 (lr) is clobbered by bl, so functions that call save it. Each value
 * the program keeps lives in a .bss variable, addressed with adrp + :lo12:.
 */

#include "pqc_asm.h"

/* Length of msg and msg_bad below (checked where they are defined). */
#define MSG_LEN 34

/* reg = &sym */
.macro ADDR reg, sym
        adrp    \reg, \sym
        add     \reg, \reg, :lo12:\sym
.endm

/* reg = *(uint64_t *)&sym */
.macro LDG reg, sym
        adrp    \reg, \sym
        ldr     \reg, [\reg, :lo12:\sym]
.endm

/* *(uint64_t *)&sym = reg (x9 is scratch) */
.macro STG reg, sym
        adrp    x9, \sym
        str     \reg, [x9, :lo12:\sym]
.endm

/* Report the flags of the preceding cmp/tst: ok if condition `cc` holds. */
.macro CHECK cc, name
        cset    w0, \cc
        ADDR    x1, \name
        bl      report
.endm

/* Global `ptr` = xmalloc(global `len`). */
.macro ALLOC ptr, len
        LDG     x0, \len
        bl      xmalloc
        STG     x0, \ptr
.endm

/* Global `dst` = fn(global `ctx`). */
.macro QUERY dst, fn, ctx
        LDG     x0, \ctx
        bl      \fn
        STG     x0, \dst
.endm

/* w0 = fn(ctx, msg, MSG_LEN, *sigptr, *siglen, *pk): pqc_sig_verify. */
.macro VERIFY ctx, message, sigptr, siglen, pk
        LDG     x0, \ctx
        ADDR    x1, \message
        mov     x2, #MSG_LEN
        LDG     x3, \sigptr
        LDG     x4, \siglen
        LDG     x5, \pk
        bl      pqc_sig_verify
.endm

        .text

/* void report(int ok, const char *name) */
        .type   report, %function
report:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        mov     x2, x1                  /* name */
        ADDR    x10, ntests
        ldr     w11, [x10]
        add     w11, w11, #1
        str     w11, [x10]
        mov     w1, w11                 /* test number */
        cbnz    w0, 1f
        ADDR    x10, nfail
        ldr     w12, [x10]
        add     w12, w12, #1
        str     w12, [x10]
        ADDR    x0, fmt_notok
        b       2f
1:      ADDR    x0, fmt_ok
2:      bl      printf
        ldp     x29, x30, [sp], #16
        ret
        .size   report, .-report

/* void *xmalloc(size_t n): malloc that aborts instead of returning NULL. */
        .type   xmalloc, %function
xmalloc:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        bl      malloc
        cbz     x0, 1f
        ldp     x29, x30, [sp], #16
        ret
1:      bl      abort
        .size   xmalloc, .-xmalloc

/* int find_name(int (*count)(void), const char *(*name)(int), const char *want) */
        .type   find_name, %function
find_name:
        stp     x29, x30, [sp, #-48]!
        mov     x29, sp
        stp     x19, x20, [sp, #16]
        stp     x21, x22, [sp, #32]
        mov     x19, x1                 /* name() */
        mov     x20, x2                 /* want */
        blr     x0                      /* count() */
        mov     w21, w0                 /* n */
        mov     w22, #0                 /* i */
3:      cmp     w22, w21
        b.ge    4f
        mov     w0, w22
        blr     x19
        cbz     x0, 5f
        mov     x1, x20
        bl      strcmp
        cbz     w0, 6f                  /* found */
5:      add     w22, w22, #1
        b       3b
6:      mov     w0, #1
        b       7f
4:      mov     w0, #0
7:      ldp     x21, x22, [sp, #32]
        ldp     x19, x20, [sp, #16]
        ldp     x29, x30, [sp], #48
        ret
        .size   find_name, .-find_name

        .globl  main
        .type   main, %function
main:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp

/* ---- init and version ------------------------------------------------- */
        bl      pqc_init
        cmp     w0, #PQC_OK
        CHECK   eq, t_init
        bl      pqc_version
        cbz     x0, 1f
        ldrb    w0, [x0]                /* non-empty string */
1:      cmp     w0, #0
        CHECK   ne, t_version

/* ---- enumeration -------------------------------------------------------- */
        bl      pqc_kem_algorithm_count
        cmp     w0, #0
        CHECK   gt, t_kem_count
        adrp    x0, :got:pqc_kem_algorithm_count
        ldr     x0, [x0, :got_lo12:pqc_kem_algorithm_count]
        adrp    x1, :got:pqc_kem_algorithm_name
        ldr     x1, [x1, :got_lo12:pqc_kem_algorithm_name]
        ADDR    x2, s_mlkem768
        bl      find_name
        cmp     w0, #0
        CHECK   ne, t_kem_listed
        adrp    x0, :got:pqc_sig_algorithm_count
        ldr     x0, [x0, :got_lo12:pqc_sig_algorithm_count]
        adrp    x1, :got:pqc_sig_algorithm_name
        ldr     x1, [x1, :got_lo12:pqc_sig_algorithm_name]
        ADDR    x2, s_mldsa65
        bl      find_name
        cmp     w0, #0
        CHECK   ne, t_sig_listed

/* ---- ML-KEM-768 ----------------------------------------------------------- */
        ADDR    x0, s_mlkem768
        bl      pqc_kem_new
        STG     x0, kem
        cmp     x0, #0
        CHECK   ne, t_kem_new
        LDG     x0, kem
        cbz     x0, kem_done

        QUERY   pk_len, pqc_kem_public_key_size, kem
        QUERY   sk_len, pqc_kem_secret_key_size, kem
        QUERY   ct_len, pqc_kem_ciphertext_size, kem
        QUERY   ss_len, pqc_kem_shared_secret_size, kem
        LDG     x0, pk_len
        cmp     x0, #1184
        CHECK   eq, t_pk_size
        LDG     x0, sk_len
        cmp     x0, #2400
        CHECK   eq, t_sk_size
        LDG     x0, ct_len
        cmp     x0, #1088
        CHECK   eq, t_ct_size
        LDG     x0, ss_len
        cmp     x0, #32
        CHECK   eq, t_ss_size
        ALLOC   pk, pk_len
        ALLOC   sk, sk_len
        ALLOC   ct, ct_len
        ALLOC   ss1, ss_len
        ALLOC   ss2, ss_len

        LDG     x0, kem                 /* keygen(kem, pk, sk) */
        LDG     x1, pk
        LDG     x2, sk
        bl      pqc_kem_keygen
        cmp     w0, #PQC_OK
        CHECK   eq, t_kem_keygen
        LDG     x0, kem                 /* encaps(kem, ct, ss1, pk) */
        LDG     x1, ct
        LDG     x2, ss1
        LDG     x3, pk
        bl      pqc_kem_encaps
        cmp     w0, #PQC_OK
        CHECK   eq, t_kem_encaps
        LDG     x0, kem                 /* decaps(kem, ss2, ct, sk) */
        LDG     x1, ss2
        LDG     x2, ct
        LDG     x3, sk
        bl      pqc_kem_decaps
        cmp     w0, #PQC_OK
        CHECK   eq, t_kem_decaps
        LDG     x0, ss1
        LDG     x1, ss2
        LDG     x2, ss_len
        bl      memcmp
        cmp     w0, #0
        CHECK   eq, t_kem_match

        /* Flip one ciphertext bit: decaps still succeeds (implicit
         * rejection) but yields a different secret. */
        LDG     x0, ct
        ldrb    w1, [x0, #500]
        eor     w1, w1, #1
        strb    w1, [x0, #500]
        LDG     x0, kem
        LDG     x1, ss2
        LDG     x2, ct
        LDG     x3, sk
        bl      pqc_kem_decaps
        cmp     w0, #PQC_OK
        CHECK   eq, t_kem_tamper_ok
        LDG     x0, ss1
        LDG     x1, ss2
        LDG     x2, ss_len
        bl      memcmp
        cmp     w0, #0
        CHECK   ne, t_kem_tamper_differs

        LDG     x0, kem
        bl      pqc_kem_free
kem_done:

/* ---- ML-DSA-65 ------------------------------------------------------------ */
        ADDR    x0, s_mldsa65
        bl      pqc_sig_new
        STG     x0, sig
        cmp     x0, #0
        CHECK   ne, t_sig_new
        LDG     x0, sig
        cbz     x0, sig_done

        QUERY   spk_len, pqc_sig_public_key_size, sig
        QUERY   ssk_len, pqc_sig_secret_key_size, sig
        QUERY   smax, pqc_sig_max_signature_size, sig
        LDG     x0, spk_len
        cmp     x0, #1952
        CHECK   eq, t_spk_size
        LDG     x0, ssk_len
        cmp     x0, #4032
        CHECK   eq, t_ssk_size
        ALLOC   spk, spk_len
        ALLOC   ssk, ssk_len
        ALLOC   sigbuf, smax

        LDG     x0, sig
        LDG     x1, spk
        LDG     x2, ssk
        bl      pqc_sig_keygen
        cmp     w0, #PQC_OK
        CHECK   eq, t_sig_keygen

        LDG     x0, smax                /* siglen = max */
        STG     x0, siglen
        LDG     x0, sig                 /* sign(sig, sigbuf, &siglen, msg, len, ssk) */
        LDG     x1, sigbuf
        ADDR    x2, siglen
        ADDR    x3, msg
        mov     x4, #MSG_LEN
        LDG     x5, ssk
        bl      pqc_sig_sign
        cmp     w0, #PQC_OK
        CHECK   eq, t_sig_sign

        VERIFY  sig, msg, sigbuf, siglen, spk
        cmp     w0, #PQC_OK
        CHECK   eq, t_sig_verify
        VERIFY  sig, msg_bad, sigbuf, siglen, spk
        cmn     w0, #-PQC_ERROR_VERIFICATION_FAILED
        CHECK   eq, t_sig_tamper

        LDG     x0, sig
        bl      pqc_sig_free
sig_done:

/* ---- LMS-SHA256-H10 (stateful) -------------------------------------------- */
        ADDR    x0, s_lms
        bl      pqc_sig_new
        STG     x0, lms
        cmp     x0, #0
        CHECK   ne, t_lms_new
        LDG     x0, lms
        cbz     x0, lms_done

        LDG     x0, lms
        bl      pqc_sig_is_stateful
        cmp     w0, #1
        CHECK   eq, t_lms_stateful
        QUERY   lpk_len, pqc_sig_public_key_size, lms
        QUERY   lsk_len, pqc_sig_secret_key_size, lms
        QUERY   lmax, pqc_sig_max_signature_size, lms
        ALLOC   lpk, lpk_len
        ALLOC   lsk, lsk_len
        ALLOC   lsk0, lsk_len
        ALLOC   lsig1, lmax
        ALLOC   lsig2, lmax

        LDG     x0, lms
        LDG     x1, lpk
        LDG     x2, lsk
        bl      pqc_sig_keygen
        cmp     w0, #PQC_OK
        CHECK   eq, t_lms_keygen

        /* The stateless entry point must refuse a stateful scheme. */
        LDG     x0, lmax
        STG     x0, lsig1_len
        LDG     x0, lms
        LDG     x1, lsig1
        ADDR    x2, lsig1_len
        ADDR    x3, msg
        mov     x4, #MSG_LEN
        LDG     x5, lsk
        bl      pqc_sig_sign
        cmn     w0, #-PQC_ERROR_NOT_SUPPORTED
        CHECK   eq, t_lms_stateless_refused

        /* Two signatures; the key must change after each one. */
        LDG     x0, lsk0
        LDG     x1, lsk
        LDG     x2, lsk_len
        bl      memcpy
        LDG     x0, lmax
        STG     x0, lsig1_len
        LDG     x0, lms
        LDG     x1, lsig1
        ADDR    x2, lsig1_len
        ADDR    x3, msg
        mov     x4, #MSG_LEN
        LDG     x5, lsk
        bl      pqc_sig_sign_stateful
        cmp     w0, #PQC_OK
        CHECK   eq, t_lms_sign1
        LDG     x0, lsk
        LDG     x1, lsk0
        LDG     x2, lsk_len
        bl      memcmp
        cmp     w0, #0
        CHECK   ne, t_lms_advanced1

        LDG     x0, lsk0
        LDG     x1, lsk
        LDG     x2, lsk_len
        bl      memcpy
        LDG     x0, lmax
        STG     x0, lsig2_len
        LDG     x0, lms
        LDG     x1, lsig2
        ADDR    x2, lsig2_len
        ADDR    x3, msg
        mov     x4, #MSG_LEN
        LDG     x5, lsk
        bl      pqc_sig_sign_stateful
        cmp     w0, #PQC_OK
        CHECK   eq, t_lms_sign2
        LDG     x0, lsk
        LDG     x1, lsk0
        LDG     x2, lsk_len
        bl      memcmp
        cmp     w0, #0
        CHECK   ne, t_lms_advanced2

        VERIFY  lms, msg, lsig1, lsig1_len, lpk
        cmp     w0, #PQC_OK
        CHECK   eq, t_lms_verify1
        VERIFY  lms, msg, lsig2, lsig2_len, lpk
        cmp     w0, #PQC_OK
        CHECK   eq, t_lms_verify2
        VERIFY  lms, msg_bad, lsig1, lsig1_len, lpk
        cmp     w0, #PQC_OK
        CHECK   ne, t_lms_tamper

        LDG     x0, lms
        bl      pqc_sig_free
lms_done:

/* ---- unknown algorithm ---------------------------------------------------- */
        ADDR    x0, s_bogus
        bl      pqc_kem_new
        cmp     x0, #0
        CHECK   eq, t_unknown_kem
        ADDR    x0, s_bogus
        bl      pqc_sig_new
        cmp     x0, #0
        CHECK   eq, t_unknown_sig
        ADDR    x0, s_bogus
        bl      pqc_kem_is_enabled
        cmp     w0, #0
        CHECK   eq, t_unknown_disabled
        mov     w0, #PQC_ERROR_NOT_SUPPORTED
        bl      pqc_status_string
        cmp     x0, #0
        CHECK   ne, t_status_string

/* ---- plan and exit status ------------------------------------------------- */
        bl      pqc_cleanup
        ADDR    x0, fmt_plan
        ADDR    x1, ntests
        ldr     w1, [x1]
        bl      printf
        ADDR    x0, nfail
        ldr     w0, [x0]
        cmp     w0, #0
        cset    w0, ne                  /* exit 1 if anything failed */
        ldp     x29, x30, [sp], #16
        ret
        .size   main, .-main

        .section .rodata
fmt_ok:         .asciz "ok %d - %s\n"
fmt_notok:      .asciz "not ok %d - %s\n"
fmt_plan:       .asciz "1..%d\n"
s_mlkem768:     .asciz "ML-KEM-768"
s_mldsa65:      .asciz "ML-DSA-65"
s_lms:          .asciz "LMS-SHA256-H10"
s_bogus:        .asciz "NOT-AN-ALGORITHM"
msg:            .ascii "libpqc-dyber assembly binding test"
        .if     . - msg - MSG_LEN
        .error  "MSG_LEN does not match msg"
        .endif
msg_bad:        .ascii "libpqc-dyber assembly binding tesT"
t_init:         .asciz "pqc_init returns PQC_OK"
t_version:      .asciz "pqc_version is a non-empty string"
t_kem_count:    .asciz "pqc_kem_algorithm_count > 0"
t_kem_listed:   .asciz "ML-KEM-768 is enumerated"
t_sig_listed:   .asciz "ML-DSA-65 is enumerated"
t_kem_new:      .asciz "pqc_kem_new(ML-KEM-768)"
t_pk_size:      .asciz "ML-KEM-768 public key is 1184 bytes"
t_sk_size:      .asciz "ML-KEM-768 secret key is 2400 bytes"
t_ct_size:      .asciz "ML-KEM-768 ciphertext is 1088 bytes"
t_ss_size:      .asciz "ML-KEM-768 shared secret is 32 bytes"
t_kem_keygen:   .asciz "ML-KEM-768 keygen"
t_kem_encaps:   .asciz "ML-KEM-768 encaps"
t_kem_decaps:   .asciz "ML-KEM-768 decaps"
t_kem_match:    .asciz "ML-KEM-768 shared secrets match"
t_kem_tamper_ok:      .asciz "ML-KEM-768 decaps of a modified ciphertext returns PQC_OK"
t_kem_tamper_differs: .asciz "ML-KEM-768 modified ciphertext gives a different secret"
t_sig_new:      .asciz "pqc_sig_new(ML-DSA-65)"
t_spk_size:     .asciz "ML-DSA-65 public key is 1952 bytes"
t_ssk_size:     .asciz "ML-DSA-65 secret key is 4032 bytes"
t_sig_keygen:   .asciz "ML-DSA-65 keygen"
t_sig_sign:     .asciz "ML-DSA-65 sign"
t_sig_verify:   .asciz "ML-DSA-65 verify"
t_sig_tamper:   .asciz "ML-DSA-65 rejects a modified message (PQC_ERROR_VERIFICATION_FAILED)"
t_lms_new:      .asciz "pqc_sig_new(LMS-SHA256-H10)"
t_lms_stateful: .asciz "LMS-SHA256-H10 is stateful"
t_lms_keygen:   .asciz "LMS-SHA256-H10 keygen"
t_lms_stateless_refused: .asciz "pqc_sig_sign refuses LMS (PQC_ERROR_NOT_SUPPORTED)"
t_lms_sign1:    .asciz "LMS-SHA256-H10 first stateful signature"
t_lms_advanced1: .asciz "LMS secret key advanced after the first signature"
t_lms_sign2:    .asciz "LMS-SHA256-H10 second stateful signature"
t_lms_advanced2: .asciz "LMS secret key advanced after the second signature"
t_lms_verify1:  .asciz "LMS first signature verifies"
t_lms_verify2:  .asciz "LMS second signature verifies"
t_lms_tamper:   .asciz "LMS rejects a modified message"
t_unknown_kem:  .asciz "pqc_kem_new(unknown) returns NULL"
t_unknown_sig:  .asciz "pqc_sig_new(unknown) returns NULL"
t_unknown_disabled: .asciz "pqc_kem_is_enabled(unknown) is 0"
t_status_string: .asciz "pqc_status_string(PQC_ERROR_NOT_SUPPORTED) is a string"

        .bss
        .balign 8
ntests:   .zero 4
nfail:    .zero 4
kem:      .zero 8
pk_len:   .zero 8
sk_len:   .zero 8
ct_len:   .zero 8
ss_len:   .zero 8
pk:       .zero 8
sk:       .zero 8
ct:       .zero 8
ss1:      .zero 8
ss2:      .zero 8
sig:      .zero 8
spk_len:  .zero 8
ssk_len:  .zero 8
smax:     .zero 8
spk:      .zero 8
ssk:      .zero 8
sigbuf:   .zero 8
siglen:   .zero 8
lms:      .zero 8
lpk_len:  .zero 8
lsk_len:  .zero 8
lmax:     .zero 8
lpk:      .zero 8
lsk:      .zero 8
lsk0:     .zero 8
lsig1:    .zero 8
lsig2:    .zero 8
lsig1_len: .zero 8
lsig2_len: .zero 8

        .section .note.GNU-stack,"",@progbits
