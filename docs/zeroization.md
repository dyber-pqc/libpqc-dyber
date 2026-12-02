# Zeroization

This page covers how libpqc-dyber removes secret material from memory once
it is no longer needed. It records the 0.4.0 audit: what was checked, what
was wrong, what changed, and how it is tested. It also says what the
library cannot do.

"Secret" means anything that would help an attacker recover a key, a
shared secret or a signing nonce. That includes:

- seeds;
- expanded or unpacked secret keys;
- noise and error vectors;
- ephemeral keys;
- KEM messages and their hashes;
- signing masks (ML-DSA's `y`, ECDSA's `k`);
- hash and PRF states that absorbed any of these.

Public values are not wiped on purpose: public keys, ciphertexts, released
signatures, public seeds and Merkle nodes.

## The three layers

1. **Explicit wipes in the code that holds secrets.** Every buffer that
   holds a secret is wiped with `pqc_memzero()` before it leaves scope, on
   every return path. That covers first-party algorithm code, the glue
   around vendored code, the hybrids and the shared hash code.
   `pqc_memzero()` cannot be optimised away: it uses `SecureZeroMemory`,
   `memset_s` or `explicit_bzero` where available, and otherwise a call
   through a volatile function pointer. Heap buffers are wiped before they
   are freed: `pqc_free()` wipes, and buffers from `malloc` get
   `pqc_memzero()` first. A plain `memset()` before a return or a `free()`
   is a dead store the compiler may delete, so the audit replaced the ones
   it found.

2. **The dispatcher wipes failed outputs.** `src/core/kem/kem.c` and
   `src/core/sig/sig.c` sit between the public API and every algorithm.
   When an operation fails they zero what it may have half-written:
   - `pqc_kem_keygen()` / `pqc_sig_keygen()` zero both the public and the
     secret key buffers;
   - `pqc_kem_encaps()` / `pqc_kem_decaps()` zero the shared secret;
   - the signing functions zero the signature buffer
     (`pqc_sig_max_signature_size()` bytes) and set `*signature_len` to 0.

   The secret key of a stateful scheme is the caller's state and is never
   touched. This holds for every algorithm, including ones added later,
   without each having to get it right.

3. **The dispatcher wipes the stack.** Right after keygen, encaps, decaps
   or signing returns, the dispatcher calls `pqc_stack_wipe(n)`
   (`src/core/common/mem.c`). It zeroes `n` bytes of stack below its own
   frame, which is where the algorithm's frames just were. That reaches
   temporaries nobody wrote a wipe for, such as locals deep inside the
   vendored reference implementations and the message schedule of SHA-2.
   `n` is per algorithm (`stack_wipe_bytes` in its vtable), set from that
   algorithm's measured stack use (table below). The default, used when the
   field is 0, is 32 KiB.

   The wipe recurses in 4 KiB frames, each zeroing a local array. A call
   after the recursive call keeps each frame alive, so the compiler cannot
   turn the recursion into a loop that reuses one frame. Each frame still
   holds its own return address, saved registers and canary. These are
   bookkeeping, not secrets.

Layer 1 is the primary mechanism. Layers 2 and 3 catch what it misses, and
they apply automatically to new algorithms.

## How it is tested

- **`tests/unit/test_zeroize.c` (ctest `test_zeroize`).** Runs every
  algorithm, experimental ones included, through the public API. It checks
  keygen and encaps, decaps with a valid ciphertext and with a tampered
  one (the implicit-rejection path), keygen and signing. For each
  operation it:
  1. fills a 448 KiB stack region with `0xA5`;
  2. runs the operation from the same depth;
  3. reads the region back.

  After a correct wipe the region holds only `0xA5`, zeros and a small,
  bounded amount of bookkeeping. Data left by a frame the wipe did not
  reach exceeds the allowance and fails the test, naming the algorithm.
  The test is skipped under AddressSanitizer, MemorySanitizer and MSVC
  `/RTC`, where locals do not sit on the real stack or every frame is
  pre-filled.

  With the wipe in place, all 222 checks pass with gcc 13 (`-O0`, `-O1`,
  Release), clang 18 (`-O0`, `-O1`, Release, and UBSan at `-O1`) and MSVC
  (Release). The largest residue is at least 600
  bytes under the allowance. Two negative controls were run by hand (gcc
  13, Release) to show the test detects what it should:
  - **Stack wipe disabled:** all 222 checks fail.
  - **HQC-256's wipe cut from 208 to 100 KiB:** the four HQC-256 checks
    fail, reporting 37 to 86 KB left behind, and nothing else does.
- **`tests/unit/test_rng.c`.** Installs a failing RNG and checks that
  `pqc_kem_keygen()` returns `PQC_ERROR_RNG_FAILED` and leaves the
  secret-key buffer all zero.
- **Known-answer and round-trip tests.** They show the added wipes did not
  change any output: all of `ctest` passes, including every family's KATs,
  ACVP and Wycheproof.

## Stack wipe sizes

Measured on x86-64 as the deepest stack use, through the public API, of
keygen, encaps/decaps or signing: with gcc 13 at `-O0` and `-O2`, then
checked with `test_zeroize` under gcc and clang 18 at `-O0`, `-O1` and
Release, and MSVC Release. Each `*_STACK_KIB` value is the largest seen,
in KiB, rounded up.
`PQC_STACK_WIPE_KIB()` adds a 4 KiB margin. Every algorithm not listed
uses less than the 32 KiB default:

- ML-KEM: 22 KiB.
- BIKE: 11 KiB.
- NTRU: up to 26 KiB.
- UOV: up to 30 KiB.
- FrodoKEM, FN-DSA, SLH-DSA, SPHINCS+, LMS, XMSS: under 8 KiB.
- The hybrid KEMs: 22 KiB.

| Algorithm | Measured | Wiped |
|---|---|---|
| HQC-128 / 192 / 256 | 66 / 131 / 208 KiB | +4 KiB |
| Classic McEliece 348864 / 460896 / 6688128 / 6960119 / 8192128 | 24 / 38 / 47 / 48 / 54 KiB | +4 KiB |
| sntrup761 / 857 / 953 / 1013 / 1277 | 57 / 63 / 70 / 75 / 99 KiB | +4 KiB |
| ML-DSA-44 / 65 / 87, ML-DSA hybrids | 121 KiB | +4 KiB |
| MAYO-1 / 2 / 3 / 5 | 53 / 19 / 102 / 180 KiB | +4 KiB |
| SNOVA-24-5-4 / 25-8-3 / 28-17-3 | 85 / 88 / 259 KiB (the last two under clang `-O1`; gcc: 51 / 135) | +4 KiB |
| CROSS-RSDP-128 / 192 / 256 (fast, small) | 11, 12 / 21, 21 / 33, 35 KiB | +4 KiB |

The stack use is dominated by arrays, so for most algorithms it barely
differs between compilers and optimisation levels. SNOVA is the
exception: clang at `-O1` uses almost twice gcc's stack for SNOVA-25-8-3
signing and SNOVA-28-17-3, which `test_zeroize` caught, and its sizes
follow clang. `test_zeroize` runs in every CI test job except the
AddressSanitizer and MemorySanitizer builds: Linux gcc and clang, UBSan,
macOS, MinGW, MSVC Release and FreeBSD. A compiler that needs more stack
than the wipe covers therefore fails there. When an algorithm is added or replaced, measure
it and set `stack_wipe_bytes` if it needs more than 32 KiB.
`test_zeroize` prints each operation's depth, and fails if it is not
covered.

Cost: zeroing 32 KiB takes about 1-2 microseconds. That is a few percent
of an ML-KEM decapsulation and much less for everything else.

## What was checked, and what was fixed

### Shared code

| Where | Finding | Change |
|---|---|---|
| `kem.c`, `sig.c` (dispatcher) | A failed keygen, encaps, decaps or sign left half-written secret output in the caller's buffers. No stack hygiene for algorithms that do not wipe their own temporaries. | Layers 2 and 3 above. |
| `common/hash/sha2.c` | SHA-256/512 final wiped the context with `memset` (removable). HMAC-SHA-256/512 wiped the padded key and inner hash with `memset` before returning, a dead store compilers do remove. The `K ^ ipad` and `K ^ opad` blocks were never wiped. | `pqc_memzero()` in all of these. |
| `common/hash/sha3.c` | The one-shot SHA3-256/384/512 and SHAKE128/256 left the Keccak state, which absorbed the input (often a seed or key), on the stack. | Wiped after squeezing. |
| `common/mem.c` | | New `pqc_stack_wipe()`. |

### ML-KEM (first-party)

| Where | Finding | Change |
|---|---|---|
| `mlkem.c` keygen | The coins (d, z) were never wiped, on success or on RNG failure. | Wiped on both paths. |
| `mlkem.c` encaps | m, the G input and (K, r) were never wiped. | Wiped. |
| `mlkem.c` decaps | m', (K', r'), the re-encryption c' and the J(z ‖ c) SHAKE state (which absorbed z) were never wiped. | Wiped. |
| `indcpa.c` | Key generation left sigma, its G input, s and e. Encryption left r, e1, e2, the message polynomial and v. Decryption left the unpacked s and the message polynomial. | Wiped. |
| `poly.c` getnoise | The PRF output that becomes the noise, and the seed ‖ nonce input, were never wiped. | Wiped. |

### ML-DSA (first-party)

| Where | Finding | Change |
|---|---|---|
| `mldsa.c` keygen | The seed buffer was not wiped when the RNG failed. The success path was already correct. | Wiped. |
| `mldsa.c` sign | If the RNG failed, the function returned with the whole unpacked secret key on the stack: K and tr in the seed buffer, plus s1, s2 and t0. On success, the mask y (which, with the released z = y + c·s1, gives s1 away), w0 and the SHAKE state that absorbed K and rnd were left. | Wiped on both paths. |

### Hybrids and their classical halves (first-party)

| Where | Finding | Change |
|---|---|---|
| `x25519.c` | The clamped scalar and the Montgomery-ladder state were never wiped. Keygen left a partial key on RNG failure. | Wiped. |
| `ed25519.c` | az, the nonce and its hash were already wiped. On RNG failure, keygen left a partial key. | Keygen RNG-failure path fixed. Also wipes k, k_hash and the hash context (hygiene). |
| `ecdsa_p256.c` | Sign did not wipe the private scalar d on its early error returns. It did not wipe k on the r = 0 and s = 0 paths, and never wiped k⁻¹ or r·d. Keygen left a partial scalar on RNG failure. | Single exit path that wipes d, k (bytes and field element), k⁻¹, r·d and s. Keygen fixed. |
| `ecdh_p256.c` | The shared point S was never wiped. Keygen left a partial key on RNG failure. | Wiped. |
| `hybrid_kem.c` | The ephemeral secret was not wiped when ephemeral keygen failed. On P-256 keygen failure the P-256 secret was not wiped. Partial classical shared secrets were left on error paths. | Wiped on those paths. |
| `hybrid_sig.c` | No temporaries of its own. Failed outputs are handled by the dispatcher. | None. |

### SLH-DSA and SPHINCS+ (first-party)

| Where | Finding | Change |
|---|---|---|
| `thash_sha2.c` | The SHA-256/512 tweak contexts and digests, whose input is SK.seed or a WOTS+/FORS chain value, were never wiped. In PRF_msg, the HMAC contexts, `ipad`/`opad` (keyed with SK.prf), the inner hash and the output were never wiped. | Wiped. |
| `thash_shake.c` | The SHAKE state in thash, PRF (absorbed SK.seed) and PRF_msg (absorbed SK.prf) was never wiped. | Wiped. |
| `fors.c` | The FORS leaf secret value was never wiped. | Wiped. |
| `slhdsa.c` | opt_rand was never wiped. | Wiped after computing R, and on RNG failure. |
| `sphincsplus.c` | Wrappers only. | None. |

### LMS and XMSS (first-party)

| Where | Finding | Change |
|---|---|---|
| `lmots.c` | The intermediate chain value and the SHA-256 contexts that absorbed chain values or the leaf seed (including the randomizer's) were never wiped. | Wiped. |
| `hss.c`, `lms.c` | Leaf-seed contexts (absorbed SEED) were never wiped. Keygen left a partial seed when the second RNG call failed. | Wiped. |
| `xmss/wots.c` | The core hash context (keyed with SK_SEED or SK_PRF) and F's masked input were never wiped. | Wiped. |
| `xmss/xmss.c` | Keygen returned without wiping SK_SEED and SK_PRF when the second or third RNG call failed. Tree construction ignored allocation failure, so keygen could publish a key whose root was all zero, and signing could return OK with an incomplete authentication path. | Single exit path. Allocation failure now returns `PQC_ERROR_ALLOC`. Signing builds the authentication path before the WOTS+ signature, so a failure never leaves a one-time signature for an index whose state was not advanced. |

### BIKE (first-party)

| Where | Finding | Change |
|---|---|---|
| `gf2x.c` | The Karatsuba scratch buffer was freed without wiping on success and both error paths. It holds sums of the operands: secret during keygen (h0, h0⁻¹) and encapsulation (e1). The partial product was freed without wiping on the error path. | Wiped before `free()`. |
| `decode.c` | The flip mask (error bits, about 10 KB) was never wiped. | Wiped. |
| `bike.c`, `sampling.c` | Already wiped seeds, m, the error vectors and h0/h1 on every path. | None. |

### Vendored reference implementations

Each family's glue (`*_level.inc`) was audited, and so was every heap
buffer in the vendored code. Stack locals inside the vendored code are left
to the stack wipe: patching them would make re-vendoring harder (each
family's `vendor_*.py` re-applies the library's changes).

| Family | What was checked | Change |
|---|---|---|
| HQC | The reference wipes its own secrets (`memset_zero`): seeds, the PKE key, m, salt, theta, sigma, the XOF context, including on RNG failure. No heap. | None. |
| Classic McEliece | The keygen workspace is heap-allocated and already wiped before `free()` (patched in `vendor_mceliece.py`). On RNG failure it is freed before anything is written. Seeds, Goppa polynomial and error vector are on the stack. | None (stack wipe). |
| NTRU, NTRU Prime | No heap. The sntrup glue wipes outputs when the RNG fails. | None (stack wipe). |
| FN-DSA | All secrets (f, g, F, G, seed, SHAKE context) live in one heap work area, wiped before `free()` on every path. Outputs are wiped on failure. | None. |
| MAYO | The expanded secret key is freed with `mayo_secure_free` (wipe, then `free`). The reference clears its temporaries itself. | The glue's failed-signature `memset` became `pqc_memzero()`. |
| UOV | The classic variant we build allocates nothing. `ov_free()` does not wipe, but only the unused compressed-key variants call it. | None (stack wipe). |
| SNOVA | The expanded key uses `pqc_malloc`/`pqc_free` with matching sizes. | Seed pair wiped on the RNG-failure path. |
| CROSS | The signing workspace uses `pqc_calloc`/`pqc_free`, including on RNG failure. | None (stack wipe). |
| FrodoKEM | Being replaced by the official reference on a parallel branch. The dispatcher's layers 2 and 3 apply to it as to everything else. | Re-audit the new glue after the merge, and set `stack_wipe_bytes` if `test_zeroize` asks for it. |

## Limits

- **Registers and compiler copies.** C cannot wipe registers, or copies a
  compiler makes outside the measured stack range. Values left in
  callee-saved registers are overwritten by later code, not by the library.
- **Other compilers and flags.** The stack wipe covers what the algorithm
  used only if `stack_wipe_bytes` is at least its depth. The sizes come
  from gcc, clang and MSVC on x86-64. `test_zeroize` checks them on each
  CI compiler and platform (including AArch64 Linux and macOS), but not
  on compilers or flags CI does not use.
- **Sanitizer builds.** Under ASan with `detect_stack_use_after_return`,
  locals live on a heap "fake stack" that the stack wipe does not reach.
  Sanitizer builds are for testing, not deployment.
- **Memory the library does not own.** Secret keys, shared secrets and
  signatures in caller buffers are the caller's to wipe (`pqc_memzero()`).
  The library does not lock memory (`mlock`), so the OS can swap it out or
  write it to a core dump before it is wiped. Processes that must prevent
  that need to lock memory and disable core dumps themselves.
- **Signal handlers and threads.** A signal handler, or a debugger, that
  runs between an operation's return and its stack wipe can see the
  algorithm's frames.
- **Incremental hash contexts.** The internal SHAKE and SHA-2 incremental
  contexts are wiped by the code that uses them for secrets. A new call
  site that absorbs a secret must wipe its context too.
