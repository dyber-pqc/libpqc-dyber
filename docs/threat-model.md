# Threat model

This page covers what libpqc-dyber protects, against whom, and what it
relies on. For each threat it gives the defence and the test or CI job
that checks it. It covers the C library (`include/pqc`, `src/`). The
language bindings add no cryptography; the same model applies to them,
plus whatever the host language adds.

Job names below are the `name:` of a CI job, and the file is given with
it. A test name is a `ctest` test, defined in `tests/CMakeLists.txt`.

## Assets

| Asset | Where it lives | What losing it means |
|---|---|---|
| Long-term secret keys: KEM decapsulation keys, signing keys | Caller buffers; copies and expansions in library temporaries while an operation runs | Decryption of past and future traffic, or forgery |
| Stateful signing state: the LMS/XMSS leaf index | Inside the secret key, updated in place by `pqc_sig_sign_stateful()` | Reusing a one-time key lets anyone forge |
| Shared secrets | Caller buffers; intermediates in the library | Decryption of the session |
| Ephemeral secrets: encapsulation randomness m, ephemeral ECDH keys, signing masks and nonces (ML-DSA y, ECDSA k, SLH-DSA opt_rand) | Library temporaries only | Usually the long-term key: one leaked nonce or mask can reveal it |
| Correctness of verification | The return value of `pqc_sig_verify*()` | A forged signature accepted |
| Randomness | The OS generator, read through `pqc_randombytes()` | Predictable keys and nonces |
| Process integrity | Memory of the calling process | Code execution through a memory-safety bug |

## Attackers

The library is designed to withstand an attacker who can do the
following.

1. **Chosen ciphertexts.** Submit any ciphertext for decapsulation, many
   times, and see the result: success or error, the derived key's effect
   on the protocol, and timing.
2. **Chosen signatures, messages and public keys.** Submit any signature,
   message, context and public key for verification, including malformed
   and wrong-length ones.
3. **Chosen or malformed keys.** Hand the library public keys, and in some
   protocols secret keys, that do not come from key generation.
4. **Timing.** Measure the time of operations remotely over a network, or
   locally from the same machine. Locally that includes cache and branch
   predictor state shared with the victim through the microarchitecture.
5. **Concurrent use.** Call the API from many threads at once, and fork
   while doing so. This is a property applications have, not strictly an
   attacker. Correctness and secrecy must survive it.
6. **Later memory disclosure.** Read process memory after an operation
   has finished, through another bug in the application (an
   over-read, an uninitialised-memory leak) or a crash dump. The library
   then must not have left secrets behind.

## Out of scope

- **Physical side channels:** power, electromagnetic emanation, acoustic.
- **Fault injection:** voltage or clock glitching, laser, Rowhammer and
  other induced bit flips. Nothing in the library detects faulty results.
  Signatures are not re-verified before release, and no redundant
  computation is done.
- **Speculative-execution attacks** (Spectre-class) beyond what
  constant-time code gives by construction. No speculation barriers.
- **A compromised platform:** kernel, hypervisor, compiler, C library, or
  a debugger attached to the process. Also an attacker with arbitrary
  read access to the process while an operation runs.
- **Cold-boot and swap forensics.** The library does not lock memory
  (`mlock`) or disable core dumps. Callers that need this do it themselves
  (see docs/zeroization.md, "Limits").
- **Caller key management:** storing, transmitting and wiping the keys and
  secrets the caller holds. For stateful keys this includes persisting the
  updated state and never restoring an old copy.
- **A custom generator installed with `pqc_set_rng()`.** Its quality,
  thread safety and fork safety are the installer's responsibility.
- **Experimental algorithms.** Those hidden behind
  `pqc_set_experimental()` carry no guarantee of any kind.
- **Denial of service by expensive but valid work**, such as Classic
  McEliece key sizes, or key generation for large stateful trees. Inputs
  are bounds-checked so they cannot cause unbounded work or memory use,
  but resource limits are the application's.

## Assumptions

### The operating system's random number generator

All randomness comes from the OS, read fresh on every call
(`src/core/common/rand.c`):

- Windows: `BCryptGenRandom` with the system-preferred RNG.
- Linux, Android, FreeBSD 12+: `getrandom(2)` with flags 0.
- macOS, OpenBSD: `getentropy(2)`.
- Anything else: `/dev/urandom`, checked to be a character device.

The library assumes that this generator is:

1. **Cryptographically secure and seeded before first use.** With
   `getrandom(2)` and flags 0 the kernel blocks until its pool is
   initialised, so early-boot callers wait rather than receive weak output.
   The `/dev/urandom` fallback, used only when the kernel lacks `getrandom`
   (Linux before 3.17), gives no such guarantee.
2. **Independent across processes and forks.** The library keeps no
   random state of its own: no buffer, pool or user-space DRBG. A child
   after `fork()` therefore cannot repeat its parent's output, whatever the
   C library's own generator does (arc4random is deliberately not used).
3. **Not duplicated by VM snapshots or container cloning.** Restoring a
   snapshot can replay the kernel's generator state on some platforms. The
   library cannot detect that. It is out of scope, and a concern for every
   cryptographic library.

Failures are reported, never hidden. Every OS call is checked, and so is
every short read. `EINTR` and the per-call limits (256 bytes for
`getentropy`, 4 GiB for `BCryptGenRandom`) are handled by looping. A
failure becomes `PQC_ERROR_RNG_FAILED` from the operation that needed
randomness, and that operation's secret outputs are wiped. ML-DSA and
SLH-DSA use hedged signing, and fail rather than sign with a degraded
hedge. ECDSA nonces are derived deterministically (RFC 6979), so ECDSA
signing does not depend on the generator.

### Platform and caller

- The compiler translates the C correctly, and does not introduce
  secret-dependent branches into code written without them. `ctgrind`
  checks the compiled `-O2` output for the gated algorithms; see T4.
- Buffers passed in are at least the documented size
  (`pqc_*_size()`), as the API reference states for each function. The
  library cannot check the size of a caller's buffer.
- `uint64_t` arithmetic and two's-complement integers, as on every
  supported target.

## Threats, defences and how they are checked

### T1. Key recovery through decapsulation (chosen-ciphertext attacks)

**Defences:**

- Every KEM uses implicit rejection: an invalid ciphertext yields a
  pseudorandom key and `PQC_OK`. The return code, and the time taken, do
  not reveal whether the ciphertext was valid. The glue never reports the
  difference (see `hqc_level.inc` and others).
- The FIPS 203 input checks reject malformed ML-KEM keys before use.

**Checked by:**

- `test_kat_mlkem`: NIST ACVP vectors, including ciphertexts that must be
  implicitly rejected, and the encapsulation- and decapsulation-key
  checks.
- `test_security_audit` (`test_kem_implicit_rejection`): HQC, BIKE,
  FrodoKEM, ML-KEM, NTRU and Classic McEliece return the same status for
  tampered and valid ciphertexts, with a key different from the sender's.
- `test_zeroize` also decapsulates a tampered ciphertext for every KEM,
  and requires `PQC_OK`.
- `fuzz_kem` (tests/fuzz): "Fuzz Testing" in ci.yml, and ClusterFuzzLite
  in cflite_pr.yml and cflite_batch.yml.
- Timing: T4.

### T2. Forgery, or acceptance of malformed signatures

**Defences:**

- Signature lengths are checked by the dispatcher (no longer than the
  maximum) and again by each scheme.
- Contexts are bounded to 255 bytes.
- Public keys and signature encodings are validated per specification,
  including the non-canonical and low-order cases for Ed25519 and P-256.

**Checked by:**

- `test_kat_mldsa` and `test_kat_slhdsa`: NIST ACVP, including
  invalid-signature vectors.
- `test_kat_wycheproof`: Project Wycheproof vectors for Ed25519, ECDSA
  P-256, X25519 and ECDH P-256, including their invalid and edge cases.
- `test_kat_lms_rfc8554`, `test_kat_stateful_hbs`.
- The official KATs of every other family.
- `test_security_audit`: verify-length validation and context-string
  handling.
- `test_openssl_interop`: the "Interoperability" job in ci.yml, signing
  and verifying both ways against OpenSSL 3.5.
- `fuzz_sig_verify`, in the fuzzing jobs above.

### T3. Memory-safety bugs reachable from untrusted input

**Defences:**

- Length checks at the API boundary.
- Large buffers on the heap (no stack overflows on small thread stacks).
- Bounds checks in parsing.

**Checked by:**

- "Sanitizers (address / undefined / memory)" in ci.yml, run on every
  test.
- "Security Regression Suite", AddressSanitizer, UndefinedBehaviorSanitizer
  and MemorySanitizer in security.yml.
- "Valgrind Memory Check" in ci.yml, and "Valgrind Memcheck" in
  security.yml.
- Fuzzing: "Fuzz Testing" in ci.yml, and ClusterFuzzLite in
  cflite_pr.yml and cflite_batch.yml.
- Static analysis: "CodeQL (c-cpp)" in codeql.yml, "Static Analysis" in
  ci.yml, and Cppcheck and Clang Static Analyzer in security.yml.
- `test_security_audit` (`test_sig_buffer_bounds`): signing writes
  nothing past `pqc_sig_max_signature_size()`.

### T4. Timing side channels: remote and local

**Defences:**

- Constant-time code for operations on secret data: no secret-dependent
  branches or memory indices.
- Results of rejection loops that are public by design are explicitly
  declassified, e.g. ML-DSA's rejection outcome and SLH-DSA's digest once
  R is public. `PQC_CT_DECLASSIFY` marks each such place, with a comment
  explaining why it is public.
- Constant-time comparison and selection helpers (`ct_ops.c`,
  `pqc_memcmp_ct`).

**Checked by:**

- "Constant-Time Verification (ctgrind)" in ci.yml, on every push. It
  runs `tests/ct/test_ct` under Valgrind with the secrets marked undefined,
  for every algorithm in `tests/ct/ct_gate.txt`, built at `-O2`. Any
  secret-dependent branch or memory index fails the build.
- "Constant-Time Verification (ctgrind, all algorithms)" in security.yml
  runs the rest weekly and reports.

**Residual risk:**

- Algorithms not in the gate. The gate covers ML-KEM, ML-DSA, SLH-DSA,
  the hybrids, BIKE, HQC, MAYO, FrodoKEM, LMS and XMSS. The vendored
  McEliece, NTRU, NTRU Prime, FN-DSA, UOV, SNOVA and CROSS rely on their
  designers' constant-time claims, and the weekly job's report.
- Leakage that ctgrind does not model, such as variable-time multiplication
  instructions on some CPUs.

### T5. Secrets left in memory after use

**Defences** (docs/zeroization.md):

- Every secret temporary is wiped with `pqc_memzero()` on every exit path.
- Heap buffers are wiped before they are freed.
- The dispatcher wipes half-written secret outputs when an operation fails.
- After every keygen, encaps, decaps and sign, the dispatcher zeroes the
  stack region the algorithm used, sized per algorithm from measurement.

**Checked by:**

- `test_zeroize`: for every algorithm and operation, the stack region the
  algorithm used holds no data afterwards. It runs in every test job except
  the AddressSanitizer and MemorySanitizer builds: Linux gcc and clang
  (x86-64 and ARM64), UBSan, macOS, MinGW, MSVC Release and FreeBSD.
- `test_rng`: a failed key generation leaves the secret-key buffer zero.

**Residual risk:** listed under "Limits" in docs/zeroization.md, for
example registers, unlocked memory and caller buffers.

### T6. Weak, repeated or failed randomness

**Defences:**

- Fresh OS randomness on every call, with no library-side state. That is
  fork-safe by construction.
- The custom-generator pointer is read lock-free, so a fork while another
  thread is inside the RNG cannot deadlock the child.
- Errors are propagated (see Assumptions).
- Hedged signing for ML-DSA and SLH-DSA; deterministic nonces for ECDSA.

**Checked by:**

- `test_rng`. It forks 64 times while a second thread calls
  `pqc_randombytes()` and `pqc_set_rng()` in a loop. Parent and child
  each draw random bytes and generate an ML-KEM-768 key after every fork.
  All 128 draws and keys must be distinct, and every child must finish
  (an alarm catches a hang).
- `test_rng` also checks:
  - argument handling;
  - lengths around the 256-byte `getentropy` limit;
  - a 1 MiB request filled to the end;
  - that the `pqc_set_rng()` override is used and removed.
- `test_kat_mlkem` checks that key generation and encapsulation draw
  exactly the number of random bytes FIPS 203 specifies.

### T7. Concurrent use

**Defences:**

- The algorithm registries are filled once, under `pthread_once` or
  `InitOnceExecuteOnce`.
- `PQC_KEM` / `PQC_SIG` contexts are immutable after creation, and
  operations keep no shared mutable state.
- The RNG override is replaced atomically.
- The API reference states the thread-safety of each function. The
  exceptions are the process-wide settings and stateful signing, whose
  calls with the same key the caller must serialise.

**Checked by:**

- `test_registry_threads`: 16 threads make the library's first calls at
  once.
- `test_rng`: the RNG used concurrently with `fork()`.
- The Rust binding's parallel tests (the "Rust Binding" job in ci.yml).

### T8. Reuse of a stateful one-time key

**Defences:**

- `pqc_sig_sign_stateful()` advances the index inside the secret key
  before returning `PQC_OK`, and returns `PQC_ERROR_STATE_EXHAUSTED`
  when no one-time keys are left.
- XMSS keys carry their OID and tree height, and a key for another
  parameter set is refused before a one-time key is consumed.
- XMSS signing does the step that can fail (allocating the tree) before
  producing the one-time signature. An error therefore never leaves a
  one-time signature for an index that was not advanced.

**Checked by:**

- `test_security_audit`: LMS and XMSS sign-then-verify at several
  indices, and the WOTS+/XMSS invariants.
- `test_kat_stateful_hbs`.

**Residual risk:** state handling outside the process (backups,
replication, crashes before the state is stored) is the caller's
(see Out of scope).

### T9. Using a broken or unverified algorithm by mistake

**Defences:** algorithms known not to work are hidden unless the
application opts in, with `pqc_set_experimental(1)` or
`PQC_ENABLE_EXPERIMENTAL=1`.

**Checked by:** `test_security_audit` (`test_experimental_gate`).

### T10. Symbol interposition and accidental API surface

**Defences:**

- The shared library is built with hidden visibility, and exports only the
  functions declared `PQC_API`. Internal functions cannot be interposed
  by another library or called by applications as if they were API.
- On Windows the same holds through `__declspec(dllexport)`.

**Checked by:**

- `test_exported_symbols` (`tests/check_exports.cmake`): the dynamic
  symbol table holds exactly the `PQC_API` functions declared in the
  headers.
- "ABI against the latest release" in abi.yml: the public ABI changes
  only as docs/STABILITY.md allows.

### T11. Supply chain

**Defences:**

- Vendored code comes from published upstream archives, with the URL,
  version and SHA-256 recorded in each `vendor_*.py`, in the family's
  README and in `third_party.json`. Every local change is listed.
- CI actions are pinned to commit SHAs.

**Checked by:**

- Every vendored family's official KATs: the "Known-Answer & Round-Trip
  Validation" job in ci.yml.
- "Reproducible Build Check" in security.yml.
- "Scorecard analysis" in scorecard.yml.

## API reference

The public functions' contracts are documented in the headers: buffer
sizes, return codes and thread-safety. These comments are the source of
the API reference, `docs/Doxyfile`. The "Doxygen (warnings are errors)"
job (docs.yml) fails if any public function or parameter is
undocumented.

## Reporting

See SECURITY.md for how to report a vulnerability.
