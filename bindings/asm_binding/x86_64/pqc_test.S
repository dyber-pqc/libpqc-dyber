/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Calling libpqc from x86-64 assembly (System V AMD64 ABI, ELF, GNU as).
 *
 * This is the assembly binding's test program: it drives the public C
 * API (the headers in include/pqc/) directly, with no C glue, and prints one TAP line
 * per check. Build and run it with `make -C bindings/asm_binding test`.
 *
 * Calling convention: integer and pointer arguments in rdi, rsi, rdx,
 * rcx, r8, r9; the result in rax (pqc_status_t and int in eax, size_t and
 * pointers in rax); rsp 16-byte aligned at every call. Each value the
 * program keeps lives in a .bss variable, so no register has to survive
 * a call.
 */

#include "pqc_asm.h"

/* Length of msg and msg_bad below (checked where they are defined). */
#define MSG_LEN 34

/* Call an external function through the PLT (position-independent). */
.macro CALLX fn
        call    \fn\()@PLT
.endm

/* Report the flags of the preceding cmp/test: ok if condition `cc` holds. */
.macro CHECK cc, name
        set\cc  %al
        movzbl  %al, %edi
        leaq    \name(%rip), %rsi
        call    report
.endm

/* Global `ptr` = xmalloc(global `len`). */
.macro ALLOC ptr, len
        movq    \len(%rip), %rdi
        call    xmalloc
        movq    %rax, \ptr(%rip)
.endm

/* Global `dst` = fn(global `ctx`): size and property queries. */
.macro QUERY dst, fn, ctx
        movq    \ctx(%rip), %rdi
        CALLX   \fn
        movq    %rax, \dst(%rip)
.endm

        .text

/*
 * void report(int ok, const char *name)
 * Prints "ok N - name" or "not ok N - name"; counts tests and failures.
 */
        .type   report, @function
report:
        pushq   %rbx                    /* rsp is now 16-byte aligned */
        movq    %rsi, %rbx
        incl    ntests(%rip)
        leaq    fmt_ok(%rip), %rax
        testl   %edi, %edi
        jnz     1f
        incl    nfail(%rip)
        leaq    fmt_notok(%rip), %rax
1:      movq    %rax, %rdi
        movl    ntests(%rip), %esi
        movq    %rbx, %rdx
        xorl    %eax, %eax              /* variadic: no vector registers */
        CALLX   printf
        popq    %rbx
        ret
        .size   report, .-report

/* void *xmalloc(size_t n): malloc that aborts instead of returning NULL. */
        .type   xmalloc, @function
xmalloc:
        subq    $8, %rsp
        CALLX   malloc
        addq    $8, %rsp
        testq   %rax, %rax
        jz      1f
        ret
1:      CALLX   abort
        .size   xmalloc, .-xmalloc

/*
 * int find_name(int (*count)(void), const char *(*name)(int), const char *want)
 * Returns 1 if want is among name(0) .. name(count() - 1).
 */
        .type   find_name, @function
find_name:
        pushq   %rbx
        pushq   %r12
        pushq   %r13
        pushq   %r14
        pushq   %r15                    /* five pushes: rsp aligned */
        movq    %rsi, %r12              /* name() */
        movq    %rdx, %r13              /* want */
        call    *%rdi                   /* count() */
        movl    %eax, %r14d
        xorl    %ebx, %ebx              /* i */
        xorl    %r15d, %r15d            /* found */
2:      cmpl    %r14d, %ebx
        jge     3f
        movl    %ebx, %edi
        call    *%r12
        testq   %rax, %rax
        jz      4f
        movq    %rax, %rdi
        movq    %r13, %rsi
        CALLX   strcmp
        testl   %eax, %eax
        jnz     4f
        movl    $1, %r15d
4:      incl    %ebx
        jmp     2b
3:      movl    %r15d, %eax
        popq    %r15
        popq    %r14
        popq    %r13
        popq    %r12
        popq    %rbx
        ret
        .size   find_name, .-find_name

        .globl  main
        .type   main, @function
main:
        pushq   %rbp
        movq    %rsp, %rbp              /* rsp aligned from here on */

/* ---- init and version ------------------------------------------------- */
        CALLX   pqc_init
        cmpl    $PQC_OK, %eax
        CHECK   e, t_init
        CALLX   pqc_version
        testq   %rax, %rax
        jz      1f
        movzbl  (%rax), %eax            /* non-empty string */
1:      testl   %eax, %eax
        CHECK   nz, t_version

/* ---- enumeration -------------------------------------------------------- */
        CALLX   pqc_kem_algorithm_count
        cmpl    $0, %eax
        CHECK   g, t_kem_count
        movq    pqc_kem_algorithm_count@GOTPCREL(%rip), %rdi
        movq    pqc_kem_algorithm_name@GOTPCREL(%rip), %rsi
        leaq    s_mlkem768(%rip), %rdx
        call    find_name
        testl   %eax, %eax
        CHECK   nz, t_kem_listed
        movq    pqc_sig_algorithm_count@GOTPCREL(%rip), %rdi
        movq    pqc_sig_algorithm_name@GOTPCREL(%rip), %rsi
        leaq    s_mldsa65(%rip), %rdx
        call    find_name
        testl   %eax, %eax
        CHECK   nz, t_sig_listed

/* ---- ML-KEM-768 ----------------------------------------------------------- */
        leaq    s_mlkem768(%rip), %rdi
        CALLX   pqc_kem_new
        movq    %rax, kem(%rip)
        testq   %rax, %rax
        CHECK   nz, t_kem_new
        cmpq    $0, kem(%rip)
        je      kem_done

        QUERY   pk_len, pqc_kem_public_key_size, kem
        QUERY   sk_len, pqc_kem_secret_key_size, kem
        QUERY   ct_len, pqc_kem_ciphertext_size, kem
        QUERY   ss_len, pqc_kem_shared_secret_size, kem
        cmpq    $1184, pk_len(%rip)
        CHECK   e, t_pk_size
        cmpq    $2400, sk_len(%rip)
        CHECK   e, t_sk_size
        cmpq    $1088, ct_len(%rip)
        CHECK   e, t_ct_size
        cmpq    $32, ss_len(%rip)
        CHECK   e, t_ss_size
        ALLOC   pk, pk_len
        ALLOC   sk, sk_len
        ALLOC   ct, ct_len
        ALLOC   ss1, ss_len
        ALLOC   ss2, ss_len

        movq    kem(%rip), %rdi         /* keygen(kem, pk, sk) */
        movq    pk(%rip), %rsi
        movq    sk(%rip), %rdx
        CALLX   pqc_kem_keygen
        cmpl    $PQC_OK, %eax
        CHECK   e, t_kem_keygen
        movq    kem(%rip), %rdi         /* encaps(kem, ct, ss1, pk) */
        movq    ct(%rip), %rsi
        movq    ss1(%rip), %rdx
        movq    pk(%rip), %rcx
        CALLX   pqc_kem_encaps
        cmpl    $PQC_OK, %eax
        CHECK   e, t_kem_encaps
        movq    kem(%rip), %rdi         /* decaps(kem, ss2, ct, sk) */
        movq    ss2(%rip), %rsi
        movq    ct(%rip), %rdx
        movq    sk(%rip), %rcx
        CALLX   pqc_kem_decaps
        cmpl    $PQC_OK, %eax
        CHECK   e, t_kem_decaps
        movq    ss1(%rip), %rdi         /* memcmp(ss1, ss2, ss_len) */
        movq    ss2(%rip), %rsi
        movq    ss_len(%rip), %rdx
        CALLX   memcmp
        testl   %eax, %eax
        CHECK   z, t_kem_match

        /* Flip one ciphertext bit: decaps still succeeds (implicit
         * rejection) but yields a different secret. */
        movq    ct(%rip), %rax
        xorb    $1, 500(%rax)
        movq    kem(%rip), %rdi
        movq    ss2(%rip), %rsi
        movq    ct(%rip), %rdx
        movq    sk(%rip), %rcx
        CALLX   pqc_kem_decaps
        cmpl    $PQC_OK, %eax
        CHECK   e, t_kem_tamper_ok
        movq    ss1(%rip), %rdi
        movq    ss2(%rip), %rsi
        movq    ss_len(%rip), %rdx
        CALLX   memcmp
        testl   %eax, %eax
        CHECK   nz, t_kem_tamper_differs

        movq    kem(%rip), %rdi
        CALLX   pqc_kem_free
kem_done:

/* ---- ML-DSA-65 ------------------------------------------------------------ */
        leaq    s_mldsa65(%rip), %rdi
        CALLX   pqc_sig_new
        movq    %rax, sig(%rip)
        testq   %rax, %rax
        CHECK   nz, t_sig_new
        cmpq    $0, sig(%rip)
        je      sig_done

        QUERY   spk_len, pqc_sig_public_key_size, sig
        QUERY   ssk_len, pqc_sig_secret_key_size, sig
        QUERY   smax, pqc_sig_max_signature_size, sig
        cmpq    $1952, spk_len(%rip)
        CHECK   e, t_spk_size
        cmpq    $4032, ssk_len(%rip)
        CHECK   e, t_ssk_size
        ALLOC   spk, spk_len
        ALLOC   ssk, ssk_len
        ALLOC   sigbuf, smax

        movq    sig(%rip), %rdi         /* keygen(sig, spk, ssk) */
        movq    spk(%rip), %rsi
        movq    ssk(%rip), %rdx
        CALLX   pqc_sig_keygen
        cmpl    $PQC_OK, %eax
        CHECK   e, t_sig_keygen

        movq    smax(%rip), %rax        /* siglen = max */
        movq    %rax, siglen(%rip)
        movq    sig(%rip), %rdi         /* sign(sig, sigbuf, &siglen, msg, len, ssk) */
        movq    sigbuf(%rip), %rsi
        leaq    siglen(%rip), %rdx
        leaq    msg(%rip), %rcx
        movq    $MSG_LEN, %r8
        movq    ssk(%rip), %r9
        CALLX   pqc_sig_sign
        cmpl    $PQC_OK, %eax
        CHECK   e, t_sig_sign

        movq    sig(%rip), %rdi         /* verify(sig, msg, len, sigbuf, siglen, spk) */
        leaq    msg(%rip), %rsi
        movq    $MSG_LEN, %rdx
        movq    sigbuf(%rip), %rcx
        movq    siglen(%rip), %r8
        movq    spk(%rip), %r9
        CALLX   pqc_sig_verify
        cmpl    $PQC_OK, %eax
        CHECK   e, t_sig_verify

        movq    sig(%rip), %rdi         /* tampered message */
        leaq    msg_bad(%rip), %rsi
        movq    $MSG_LEN, %rdx
        movq    sigbuf(%rip), %rcx
        movq    siglen(%rip), %r8
        movq    spk(%rip), %r9
        CALLX   pqc_sig_verify
        cmpl    $PQC_ERROR_VERIFICATION_FAILED, %eax
        CHECK   e, t_sig_tamper

        movq    sig(%rip), %rdi
        CALLX   pqc_sig_free
sig_done:

/* ---- LMS-SHA256-H10 (stateful) -------------------------------------------- */
        leaq    s_lms(%rip), %rdi
        CALLX   pqc_sig_new
        movq    %rax, lms(%rip)
        testq   %rax, %rax
        CHECK   nz, t_lms_new
        cmpq    $0, lms(%rip)
        je      lms_done

        movq    lms(%rip), %rdi
        CALLX   pqc_sig_is_stateful
        cmpl    $1, %eax
        CHECK   e, t_lms_stateful
        QUERY   lpk_len, pqc_sig_public_key_size, lms
        QUERY   lsk_len, pqc_sig_secret_key_size, lms
        QUERY   lmax, pqc_sig_max_signature_size, lms
        ALLOC   lpk, lpk_len
        ALLOC   lsk, lsk_len
        ALLOC   lsk0, lsk_len
        ALLOC   lsig1, lmax
        ALLOC   lsig2, lmax

        movq    lms(%rip), %rdi
        movq    lpk(%rip), %rsi
        movq    lsk(%rip), %rdx
        CALLX   pqc_sig_keygen
        cmpl    $PQC_OK, %eax
        CHECK   e, t_lms_keygen

        /* The stateless entry point must refuse a stateful scheme. */
        movq    lmax(%rip), %rax
        movq    %rax, lsig1_len(%rip)
        movq    lms(%rip), %rdi
        movq    lsig1(%rip), %rsi
        leaq    lsig1_len(%rip), %rdx
        leaq    msg(%rip), %rcx
        movq    $MSG_LEN, %r8
        movq    lsk(%rip), %r9
        CALLX   pqc_sig_sign
        cmpl    $PQC_ERROR_NOT_SUPPORTED, %eax
        CHECK   e, t_lms_stateless_refused

        /* Two signatures; the key must change after each one. */
        movq    lsk0(%rip), %rdi        /* memcpy(lsk0, lsk, lsk_len) */
        movq    lsk(%rip), %rsi
        movq    lsk_len(%rip), %rdx
        CALLX   memcpy
        movq    lmax(%rip), %rax
        movq    %rax, lsig1_len(%rip)
        movq    lms(%rip), %rdi
        movq    lsig1(%rip), %rsi
        leaq    lsig1_len(%rip), %rdx
        leaq    msg(%rip), %rcx
        movq    $MSG_LEN, %r8
        movq    lsk(%rip), %r9
        CALLX   pqc_sig_sign_stateful
        cmpl    $PQC_OK, %eax
        CHECK   e, t_lms_sign1
        movq    lsk(%rip), %rdi
        movq    lsk0(%rip), %rsi
        movq    lsk_len(%rip), %rdx
        CALLX   memcmp
        testl   %eax, %eax
        CHECK   nz, t_lms_advanced1

        movq    lsk0(%rip), %rdi
        movq    lsk(%rip), %rsi
        movq    lsk_len(%rip), %rdx
        CALLX   memcpy
        movq    lmax(%rip), %rax
        movq    %rax, lsig2_len(%rip)
        movq    lms(%rip), %rdi
        movq    lsig2(%rip), %rsi
        leaq    lsig2_len(%rip), %rdx
        leaq    msg(%rip), %rcx
        movq    $MSG_LEN, %r8
        movq    lsk(%rip), %r9
        CALLX   pqc_sig_sign_stateful
        cmpl    $PQC_OK, %eax
        CHECK   e, t_lms_sign2
        movq    lsk(%rip), %rdi
        movq    lsk0(%rip), %rsi
        movq    lsk_len(%rip), %rdx
        CALLX   memcmp
        testl   %eax, %eax
        CHECK   nz, t_lms_advanced2

        movq    lms(%rip), %rdi
        leaq    msg(%rip), %rsi
        movq    $MSG_LEN, %rdx
        movq    lsig1(%rip), %rcx
        movq    lsig1_len(%rip), %r8
        movq    lpk(%rip), %r9
        CALLX   pqc_sig_verify
        cmpl    $PQC_OK, %eax
        CHECK   e, t_lms_verify1
        movq    lms(%rip), %rdi
        leaq    msg(%rip), %rsi
        movq    $MSG_LEN, %rdx
        movq    lsig2(%rip), %rcx
        movq    lsig2_len(%rip), %r8
        movq    lpk(%rip), %r9
        CALLX   pqc_sig_verify
        cmpl    $PQC_OK, %eax
        CHECK   e, t_lms_verify2
        movq    lms(%rip), %rdi
        leaq    msg_bad(%rip), %rsi
        movq    $MSG_LEN, %rdx
        movq    lsig1(%rip), %rcx
        movq    lsig1_len(%rip), %r8
        movq    lpk(%rip), %r9
        CALLX   pqc_sig_verify
        cmpl    $PQC_OK, %eax
        CHECK   ne, t_lms_tamper

        movq    lms(%rip), %rdi
        CALLX   pqc_sig_free
lms_done:

/* ---- unknown algorithm ---------------------------------------------------- */
        leaq    s_bogus(%rip), %rdi
        CALLX   pqc_kem_new
        testq   %rax, %rax
        CHECK   z, t_unknown_kem
        leaq    s_bogus(%rip), %rdi
        CALLX   pqc_sig_new
        testq   %rax, %rax
        CHECK   z, t_unknown_sig
        leaq    s_bogus(%rip), %rdi
        CALLX   pqc_kem_is_enabled
        testl   %eax, %eax
        CHECK   z, t_unknown_disabled
        movl    $PQC_ERROR_NOT_SUPPORTED, %edi
        CALLX   pqc_status_string
        testq   %rax, %rax
        CHECK   nz, t_status_string

/* ---- plan and exit status ------------------------------------------------- */
        CALLX   pqc_cleanup
        leaq    fmt_plan(%rip), %rdi
        movl    ntests(%rip), %esi
        xorl    %eax, %eax
        CALLX   printf
        xorl    %eax, %eax
        cmpl    $0, nfail(%rip)
        setne   %al                     /* exit 1 if anything failed */
        popq    %rbp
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
