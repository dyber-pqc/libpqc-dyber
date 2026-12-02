# Calling libpqc from assembly

Copyright (c) 2024-2026 Dyber, Inc.
SPDX-License-Identifier: Apache-2.0 OR MIT

libpqc's public API is plain C, so assembly code can call it directly using
the platform's C calling convention. No glue layer is needed. This directory
contains:

| File | What it is |
|------|------------|
| `include/pqc_asm.h` | The status codes (`PQC_OK`, `PQC_ERROR_NOT_SUPPORTED`, ...) and algorithm-type values as `#define`s that a `.S` file can include. The C headers can't be included from assembly. |
| `check_constants.c` | A compile-time check that `pqc_asm.h` matches `include/pqc/common.h`. |
| `x86_64/pqc_test.S` | A test program for the System V AMD64 ABI (GNU as, AT&T syntax). |
| `aarch64/pqc_test.S` | The same test program for AAPCS64. |
| `Makefile` | Builds and runs both programs against an installed libpqc. |

Both test programs call the API directly from assembly and print one TAP
line per check. They check:

- library initialisation and the version string;
- algorithm enumeration;
- an ML-KEM-768 round trip, including that a modified ciphertext decapsulates to a different secret;
- ML-DSA-65 sign/verify, including that a modified message is rejected with `PQC_ERROR_VERIFICATION_FAILED`;
- LMS-SHA256-H10: two `pqc_sig_sign_stateful` signatures that each advance the key, and `pqc_sig_sign` refusing the scheme;
- that unknown algorithm names return `NULL`.

They also serve as worked examples of each call.

## Running the tests

Install libpqc first (`cmake --install build`), then:

```sh
make -C bindings/asm_binding test                    # architecture from uname -m
make -C bindings/asm_binding test CC=clang PQC_PREFIX=$HOME/.local
```

`make test` builds the program twice and runs both builds: once linked
against `libpqc.so` and once against `libpqc.a`. Supported targets are ELF
targets (Linux and the BSDs) with GNU as or the LLVM integrated assembler.
The code is position-independent: calls go through the PLT, and data is
addressed RIP-relative on x86-64 and with `adrp`/`:lo12:` on AArch64. Both
`.S` files also mark the stack non-executable.

To test the AArch64 program on an x86-64 host, cross-compile libpqc
(`-DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc`, install it to a prefix), then run:

```sh
make -C bindings/asm_binding test ARCH=aarch64 CC=aarch64-linux-gnu-gcc \
     PQC_PREFIX=/opt/a64 RUN="qemu-aarch64 -L /usr/aarch64-linux-gnu"
```

## Calling conventions in brief

| | x86-64 System V | AArch64 (AAPCS64) |
|---|---|---|
| Integer and pointer arguments | `rdi, rsi, rdx, rcx, r8, r9` | `x0`–`x7` |
| Result | `eax` for `pqc_status_t` and `int`; `rax` for `size_t` and pointers | `w0` for `pqc_status_t` and `int`; `x0` for `size_t` and pointers |
| Callee-saved registers | `rbx, rbp, r12`–`r15` | `x19`–`x28`, `x29`, `x30` |
| Stack | 16-byte aligned at each `call` | 16-byte aligned at all times |

`pqc_status_t` is a C `enum`, so it is a 32-bit `int`. Compare it with
`cmpl` on x86-64, or `cmp w0` on AArch64. Negative codes such as
`PQC_ERROR_VERIFICATION_FAILED` (-6) need `cmn w0, #6` on AArch64.

Output lengths are passed by reference: `pqc_sig_sign` takes a `size_t *`.
Store the buffer's capacity there before the call. The function writes the
signature length back to the same place.

Stateful schemes (LMS, XMSS) sign only through `pqc_sig_sign_stateful`. It
updates the secret key in place, and the caller must persist the updated
key before releasing the signature.

## Windows

The test programs target ELF. On Windows x64 the same functions are called
with the Microsoft x64 convention instead:

- arguments in `rcx, rdx, r8, r9`, then on the stack;
- 32 bytes of shadow space reserved by the caller;
- `rsi` and `rdi` are callee-saved.

With MSVC, write the code for MASM (`ml64`). Link against `pqc.lib`, the
import library for `pqc.dll`, or against `pqc_static.lib` and `bcrypt.lib`.

## What libpqc does *not* contain

This directory used to describe hand-written AVX2, AVX-512, NEON and SVE
kernels under `src/asm/`. It also described a `PQC_FORCE_IMPL` variable and
a `pqc_bench` tool. None of these exist.

Every algorithm in libpqc is portable C. The only `.S` file in the library,
`src/core/common/arch/pqc_provenance.S`, contains no code. The
`PQC_ENABLE_ASM` CMake option currently controls only that file and the
compiler feature probes in `cmake/FindSIMD.cmake`.

If optimised kernels are added later, they will be internal symbols. Assembly
callers should keep using the public `pqc_*` API above.
