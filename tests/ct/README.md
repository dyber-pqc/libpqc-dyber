# Constant-time checks

Two tools check that the library's secret-dependent code runs in constant
time:

- **ctgrind** (`test_ct.c`, `run_ctgrind.py`) runs each algorithm under
  Valgrind's memcheck with every byte from the RNG marked undefined, so
  memcheck reports any branch or memory address that depends on secret
  data. It is exact about the code paths it runs, and blocks CI.
- **dudect** (`test_dudect.c`) times the real binary on two classes of
  input and tests whether the timing distributions differ. It sees what
  ctgrind cannot (variable-time instructions, the hardware), but only
  statistically, and its result depends on the machine. It runs weekly and
  reports.

## ctgrind

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O2 -g" -DPQC_ENABLE_CT_TESTING=ON \
      -DPQC_BUILD_SHARED=OFF -DPQC_BUILD_BENCHMARKS=OFF -DPQC_BUILD_CLI=OFF
cmake --build build --target test_ct
python3 tests/ct/run_ctgrind.py build/tests/test_ct --gate tests/ct/ct_gate.txt --gate-only
```

`--only NAME` restricts the run to algorithms whose name contains NAME;
`--report` and `--logs` keep the Markdown table and the full Valgrind
output. A finding is attributed to the operation (`keygen`, `encaps`,
`decaps`, `decaps-reject`, `sign`) and to the innermost library frame.

### The gate

`ct_gate.txt` lists the algorithms that must be clean. CI runs it:

| Where | Compiler | Architecture | Blocking |
|-------|----------|--------------|----------|
| `ci.yml`, job `constant-time` | gcc -O2 | x86-64 | yes |
| `constant-time.yml` | clang -O2 | x86-64 | yes |
| `constant-time.yml` | gcc -O2, clang -O2 | ARM64 (`ubuntu-24.04-arm`) | not yet: it has not had a run to show it clean |
| `security.yml` (weekly) | gcc -O2 | x86-64 | every algorithm, gated ones blocking |

Every shipped algorithm is in the gate except:

- **SNOVA** (experimental: enabled only by `pqc_set_experimental()`).
  Its reference multiplies in GF(16) with a 256-entry table indexed by
  secret values (`src/core/sig/snova/README.md`), and ctgrind reports it:
  with gcc -O2, 12 sites for SNOVA-24-5-4 (`gf16m_mul`, `gf16m_det`,
  `gf16m_scale`, `gen_a_FqS`, `sign_digest_core_ref`) and 2 for each other
  set. These are real and have not been fixed.
- The larger stateful sets (LMS H15 and up, XMSS 16 and 20), for run time
  only; they share their signing code with the sets in the gate.

The gate holds with gcc 13.3 and clang 18.1 (Ubuntu 24.04), -O2, x86-64.
Under Valgrind it takes about an hour of CPU time; the longest single run
is Classic-McEliece-8192128's key generation, about nine minutes.
`run_ctgrind.py` starts the slow algorithms first and prints each one's
time.

### What is declassified, and why

`PQC_CT_DECLASSIFY` (`src/core/common/ct_check.h`) marks a value public at
the point where the specification makes it public, so that memcheck stops
tracking it. It is used for exactly these, each with a comment at the use:

| Family | Declassified | Why it is public |
|--------|--------------|------------------|
| ML-KEM | the seed rho; the result of the decapsulation key's hash check | rho is in the public key; a key that fails the check is rejected outright |
| ML-DSA | the signing loop's accept/reject result; whether each rejection-sampled nibble of s1, s2 is accepted; c~, z and h of the accepted signature | rejected candidates are discarded; the rest is the signature |
| HQC | the key sampler's accept bit | rejection sampling: only the count of rejected candidates |
| MAYO | the public seed, the salt, whether a signing attempt repeats | as upstream |
| Classic McEliece | whether key generation's matrix is systematic; the control bits' self-check; whether each candidate error position is accepted | as upstream (`crypto_declassify`): retries and rejection sampling |
| Streamlined NTRU Prime | whether each candidate g is invertible mod 3 | KeyGen draws g until it is; a rejected g is discarded |
| FN-DSA | the public key h, the nonce, s2; the outcome of every rejection step (Gaussian sampler, BerExp's lazy comparison, signature norm, all of key generation's retries); the aggregate result of the secret-key validity checks | see `src/core/sig/fndsa/README.md`; BerExp's loop is one the specification says "does not need to be done in constant-time" |
| UOV | pk_seed; whether the vinegar's linear system was solvable | as upstream's own Valgrind build |
| CROSS | seed_pk, the salt, digest_cmt, digest_chall_2; whether each rejection-sampled candidate is accepted | public key and signature fields; rejected candidates are discarded |
| LMS | the LM-OTS digest coefficients | computed from C, I and q, which are in the signature and public key |
| Hybrids | X25519's all-zero check; whether a P-256 scalar candidate is rejected; the P-256 key range and infinity checks; ECDSA's r and s | a property of the peer's public key; rejection sampling; a key that fails is rejected outright; the signature |

Declassifying a value that is secret silences a real finding, so each of
these is reviewed like any other security-relevant change.

### Value barriers

What is branch-free in the source need not be in the binary. clang -O2
turned masked selects (`r = (a & m) | (b & ~m)`) and multiplications by a
single bit (`r = a * (b & 1)`) into conditional branches, a branch around
a whole loop, or a load whose address depends on the mask, where gcc 13
had not. ctgrind under clang found these, all of them real secret-dependent
branches or addresses in a clang build:

| Family | Where | Operation |
|--------|-------|-----------|
| BIKE | `ge_threshold` (threshold bits), `rotr_ct` (shift mask) | decaps |
| HQC | the final select between K' and K-bar | decaps |
| Classic McEliece | `gf_mul`, `pk_gen` row reduction, `layer` in controlbits | keygen |
| Streamlined NTRU Prime | `Decrypt` (weight mask), `Decap` (ciphertext-match mask) | decaps |
| FN-DSA | `zint_norm_zero` | keygen |
| UOV | `gf16v_mul_u32`, `gf256v_mul_u32` | keygen |

`src/core/common/ct_barrier.h` provides `pqc_ct_barrier_u32/u64`, an
empty `asm` statement the compiler cannot see through (a `volatile` round
trip elsewhere). Applied to the mask or bit, it keeps the arithmetic as
written. The value is unchanged, so every KAT still reproduces.

clang also vectorised some loops so that a vector instruction shifts by a
secret count (FN-DSA's `fpr_rint`, CROSS's `RESTR_TO_VAL`, HQC's support
writer, BIKE's `rotr_ct`). Vector shifts take constant time on x86, but
memcheck requires their count to be defined and reports them. A barrier on
the per-element value keeps those loops scalar, so that ctgrind can check
the rest of them.

### What a clean run means

memcheck saw no secret-dependent branch or address on the paths that run
executed, in that build, on that architecture. It does not see
variable-time instructions (division, some multipliers), paths not taken,
or what another compiler or flag set emits. Hence the second compiler,
the second architecture, and dudect.

## dudect

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS_RELEASE=-O2 \
      -DPQC_BUILD_DUDECT=ON -DPQC_BUILD_SHARED=OFF -DPQC_BUILD_BENCHMARKS=OFF -DPQC_BUILD_CLI=OFF
cmake --build build --target test_dudect
build/tests/test_dudect --seconds 45 --report dudect.md
```

Following Reparaz, Balasch and Verbauwhede, "Dude, is my code constant
time?" (DATE 2017, <https://eprint.iacr.org/2016/1123>), each test times
one operation on two classes of input, picked at random for each
measurement, and compares them with Welch's t-test, on all measurements
and on those below each of 20 percentiles (to drop the tail that
interrupts add). Both classes get the same preparation outside the timed
region (an encapsulation, a copy into the same buffer), so that they differ
only in the values the operation sees.

| Test | Class 0 | Class 1 |
|------|---------|---------|
| `decaps-ct` | one fixed valid ciphertext | a fresh valid ciphertext |
| `decaps-reject` | a fresh valid ciphertext | the same with one random bit flipped (implicit rejection; a ciphertext refused outright on public data, an invalid P-256 point in ML-KEM-1024+P256, is left out) |
| `sign-msg` | a fixed message | a random message of the same length |
| `sign-key` | a fixed secret key | one of 16 fresh secret keys |

It covers ML-KEM, HQC, ML-KEM-768+X25519 and ML-KEM-1024+P256
(decapsulation) and ML-DSA, SLH-DSA, ML-DSA-65+Ed25519 and ML-DSA-87+P256
(signing). `|t|` below 4.5 is no evidence of a difference; above 10 is a
clear one. A large `|t|` says the classes take different time on that
machine, not why; a small one over few measurements says little (the
SLH-DSA "s" sets sign in half a second or more, and even with three times
the time get only tens to hundreds; under 20 per class is reported as too
few). The `timing.yml` workflow
runs it weekly on x86-64 and ARM64 and puts the table in the job summary;
it never fails the build. `--fail-above T` makes the exit status nonzero
when some `|t|` exceeds `T`.
