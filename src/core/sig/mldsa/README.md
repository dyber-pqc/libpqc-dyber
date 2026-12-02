# ML-DSA

ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204). Since 0.4.0 the
implementation is [mldsa-native](https://github.com/pq-code-package/mldsa-native),
whose C code is proved memory-safe and type-safe with CBMC. Before that it
was an adaptation of the pq-crystals Dilithium reference code; both produce
the same keys and signatures (the NIST ACVP vectors pin them, including
deterministic signing).

## Where the code comes from

`mldsa-native/` is mldsa-native v2.1.0 from the PQ Code Package
(<https://github.com/pq-code-package/mldsa-native>, tag `v2.1.0`, commit
`c9999d77599a9f0f0281ad745ad59a83f177b22c`, released 2026-11-26; archive
<https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0>,
SHA-256 `6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f`).
It is licensed Apache-2.0 OR ISC OR MIT (`mldsa-native/LICENSE`).
v2.0.0 (2026-08-07) was mldsa-native's first stable release, after alpha
and beta releases from 2025-11; its release notes record the CBMC proofs
of the C code as complete. liboqs also builds its ML-DSA from mldsa-native.

The files are **unmodified**: `mldsa/mldsa_native.c`, `mldsa/mldsa_native.h`
and `mldsa/src/`, without `src/native/` (assembly and intrinsics backends,
not built) and `src/fips202/` (replaced, see below). Everything specific to
this library is done through the configuration options mldsa-native
documents, in files of our own:

| File | What it does |
| --- | --- |
| `mldsa_native_config.h` | The configuration (`MLD_CONFIG_FILE`). Its header comment lists every option that differs from mldsa-native's default and why. |
| `mldsa_native_fips202.h`, `mldsa_native_fips202x4.h` | Incremental SHAKE128 and SHAKE256 for mldsa-native (`MLD_CONFIG_FIPS202_CUSTOM_HEADER`), over the library's Keccak. The "x4" functions run four single instances one after the other. |
| `mldsa_native_build.c` | Compiles mldsa-native once per parameter set in one translation unit, as mldsa-native's `examples/monolithic_build_multilevel` does (`MLD_CONFIG_MULTILEVEL_BUILD`). |
| `mldsa_native_api.h` | Declares the resulting API: `pqc_mldsa_native{44,65,87}_*`. |
| `mldsa.c`, `mldsa.h`, `mldsa_params.h` | The library's ML-DSA interface, unchanged, now calling mldsa-native, plus the internal entry points below. |

The randomness comes from `pqc_randombytes()` (`MLD_CONFIG_CUSTOM_RANDOMBYTES`),
so `pqc_set_rng()` still controls it, and zeroization from `pqc_memzero()`
(`MLD_CONFIG_CUSTOM_ZEROIZE`). Only the portable C code is built, on every
platform: no native backend is enabled.

## Behaviour kept from earlier releases

- `pqc_mldsa_sign` is ML-DSA.Sign (FIPS 204 Algorithm 2): pure ML-DSA with
  M' = 0x00 || |ctx| || ctx || M, hedged, drawing the 32-byte rnd from the
  library RNG in one call. A context longer than 255 bytes is
  `PQC_ERROR_INVALID_ARGUMENT`. Deterministic signing is the same call with
  an RNG that returns zeros (that is how the ACVP deterministic vectors are
  run), or `pqc_mldsa_sign_internal` with a zero rnd.
- `pqc_mldsa_verify` is ML-DSA.Verify (Algorithm 3): a context longer than
  255 bytes, or a signature of the wrong length, does not verify.
- `pqc_mldsa_keygen` draws the 32-byte seed xi in one call.
- Sizes, key and signature formats are unchanged.

One difference: the reference code retried signing without bound;
mldsa-native stops after a fixed number of attempts (`MLD_MAX_KAPPA / L`,
thousands, where the expected number is about 4 to 5) and then returns an
error, which this library reports as `PQC_ERROR_INTERNAL`. FIPS 204
Appendix C puts the probability of that far below anything observable.

## What is proved, and what is not

mldsa-native's README and `SOUNDNESS.md` describe the proofs; in short:

- **CBMC** proves, for all C code in `mldsa/src/` (the code vendored here),
  the absence of out-of-bounds memory access and of integer overflow and
  other undefined behaviour, and the coefficient bounds each function's
  contract states, for all three parameter sets. This is bounded model
  checking against contracts, not a proof of functional correctness
  against FIPS 204; that is what the ACVP vectors below check. The
  contracts assume message and prefix lengths of at most
  `SIZE_MAX >> 12` bytes; longer messages are only passed on to SHAKE256.
- **HOL Light** proves the AArch64, x86_64 and RV32IM assembly correct and
  constant-time. That assembly is **not** built here, so those proofs do
  not apply to this library.
- The proofs treat FIPS 202 and the RNG through their contracts. Here
  those are this library's Keccak (`src/core/common/hash/`, checked by
  `test_hash` against the FIPS 202 vectors) and RNG, which the proofs do
  not cover. The adapters keep to the contracts: no aliasing between
  inputs and outputs, each function writes only its output and its
  context, and a released context is zeroized.
- The proofs are run with mldsa-native's CBMC configuration
  (`proofs/cbmc/mldsa_native_config_cbmc.h` upstream). It enables the
  key-generation pairwise consistency test and allocates the large
  temporaries through `MLD_CUSTOM_ALLOC`, which may fail, so that the
  error paths are proved too. This library's build uses neither: it
  allocates on the stack, which is the case of an allocation that
  succeeds, and skips the PCT. The other options set here change names
  and linkage, and replace FIPS 202, the RNG and zeroization by functions
  with the same contracts. None of them changes the proved code.
- Constant time: mldsa-native's C code is written to be constant-time
  (the rejection-sampling outcome, the challenge seed c~ and the public
  matrix seed are declassified, as FIPS 204 makes them public) and uses
  value barriers; it is not proved constant-time. This library checks it
  with ctgrind (below).

## How it is checked

- `tests/kat/test_kat_sig_acvp tests/kat/mldsa_acvp.txt` runs the NIST
  ACVP key generation, signing (deterministic and hedged, with context
  strings) and verification vectors through the public API.
- `tests/kat/test_kat_internal_api` runs the ACVP key generation vectors
  through `pqc_mldsa_keygen_internal`, and the ACVP "internal interface"
  groups (`tests/kat/mldsa_acvp_internal.txt`: Sign_internal and
  Verify_internal on M', and on an external mu, deterministic and hedged)
  through the entry points below.
- `tests/ct/test_ct` runs key generation, signing and verification under
  Valgrind with every random byte marked secret (ctgrind); all three
  parameter sets are in the CI gate, `tests/ct/ct_gate.txt`. With
  `PQC_ENABLE_CT_TESTING`, mldsa-native's own secret/public annotations
  (`MLD_CONFIG_CT_TESTING_ENABLED`) are active too.
- `tests/interop/openssl_interop.py` signs and verifies against OpenSSL
  3.5 in both directions, with and without a context.
- `test_sig` and the hybrids (ML-DSA-65+Ed25519, ML-DSA-87+P256)
  round-trip it.

## Internal entry points

`mldsa.h` declares, for use inside the library (seed-format keys,
HashML-DSA, external mu, tests). FIPS 204 section 3.4 restricts the
internal functions to the cryptographic module: a public API built on them
must not let the application choose M' or rnd freely.

- `pqc_mldsa_keygen_internal(params, pk, sk, xi)`: ML-DSA.KeyGen_internal
  from the 32-byte seed. FIPS 204 allows a private key to be stored as this
  seed; this regenerates (pk, sk) from it.
- `pqc_mldsa_sign_internal(params, sig, siglen, msg, msglen, prefix,
  prefixlen, rnd, sk)`: ML-DSA.Sign_internal on M' = prefix || msg. For
  HashML-DSA the prefix is 0x01 || |ctx| || ctx || OID(PH) and msg is
  PH(M); mldsa-native's `pqc_mldsa_native{44,65,87}_prepare_domain_separation_prefix`
  (in `mldsa_native_api.h`) builds that prefix and checks the hash length.
- `pqc_mldsa_verify_internal(...)`: the matching ML-DSA.Verify_internal.
- `pqc_mldsa_sign_mu(params, sig, siglen, mu, rnd, sk)`: signing with a
  64-byte mu = H(H(pk, 64) || M', 64) computed by the caller; `rnd = NULL`
  draws rnd from the library RNG.
- `pqc_mldsa_verify_mu(params, mu, sig, siglen, pk)`: the matching check.

## Rerunning the proofs

`.github/workflows/cbmc-native.yml` (manual and monthly) checks that
`mldsa-native/` is byte-for-byte the v2.1.0 release
(`vendor_mldsa.py --check`) and then runs mldsa-native's CBMC proofs from
that release in its Nix environment. To do the same by hand:

```sh
curl -L -o mldsa-native.tar.gz \
  https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0
echo "6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f  mldsa-native.tar.gz" | sha256sum -c
tar xzf mldsa-native.tar.gz
python3 src/core/sig/mldsa/vendor_mldsa.py --check mldsa-native-2.1.0
cd mldsa-native-2.1.0
git init -q && git add -A    # the proof scripts expect a git work tree
nix develop .#cbmc --experimental-features 'nix-command flakes' --command \
  ./scripts/tests cbmc --mldsa-parameter-set ALL
```

The full run takes hours and several GB of memory per job.

## Updating

Download the new release's archive, check it against the release page,
update the tag, commit and hash in `vendor_mldsa.py`, this file and the
CBMC workflow, run `python src/core/sig/mldsa/vendor_mldsa.py <extracted
directory>` from the repository root, and review the diff. Check
`mldsa_native_config.h` against the new release's
`mldsa/mldsa_native_config.h` and `FIPS202.md` for options or FIPS 202
functions that were added or changed. Then run `test_kat_mldsa`,
`test_kat_internal_api`, ctgrind and the OpenSSL interop test.
