# ML-KEM

ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203). Since 0.4.0 the
implementation is [mlkem-native](https://github.com/pq-code-package/mlkem-native),
whose C code is proved memory-safe and type-safe with CBMC. Before that it
was an adaptation of the pq-crystals Kyber reference code; both produce the
same keys, ciphertexts and shared secrets (the NIST ACVP vectors pin them).

## Where the code comes from

`mlkem-native/` is mlkem-native v2.1.0 from the PQ Code Package
(<https://github.com/pq-code-package/mlkem-native>, tag `v2.1.0`, commit
`4d69d6b0358e678e3a694ea1bb8404a41770f68e`, released 2026-11-26; archive
<https://codeload.github.com/pq-code-package/mlkem-native/tar.gz/refs/tags/v2.1.0>,
SHA-256 `ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598`).
It is licensed Apache-2.0 OR ISC OR MIT (`mlkem-native/LICENSE`).

The files are **unmodified**: `mlkem/mlkem_native.c`, `mlkem/mlkem_native.h`
and `mlkem/src/`, without `src/native/` (assembly and intrinsics backends,
not built) and `src/fips202/` (replaced, see below). Everything specific to
this library is done through the configuration options mlkem-native
documents, in files of our own:

| File | What it does |
| --- | --- |
| `mlkem_native_config.h` | The configuration (`MLK_CONFIG_FILE`). Its header comment lists every option that differs from mlkem-native's default and why. |
| `mlkem_native_fips202.h`, `mlkem_native_fips202x4.h` | SHA3-256, SHA3-512, SHAKE128 and SHAKE256 for mlkem-native (`MLK_CONFIG_FIPS202_CUSTOM_HEADER`), over the library's Keccak. The "x4" functions run four single instances one after the other. |
| `mlkem_native_build.c` | Compiles mlkem-native once per parameter set in one translation unit, as mlkem-native's `examples/monolithic_build_multilevel` does (`MLK_CONFIG_MULTILEVEL_BUILD`). |
| `mlkem_native_api.h` | Declares the resulting API: `pqc_mlkem_native{512,768,1024}_*`. |
| `mlkem.c`, `mlkem.h`, `mlkem_params.h` | The library's ML-KEM interface, unchanged, now calling mlkem-native. |

The randomness comes from `pqc_randombytes()` (`MLK_CONFIG_CUSTOM_RANDOMBYTES`),
so `pqc_set_rng()` still controls it, and zeroization from `pqc_memzero()`
(`MLK_CONFIG_CUSTOM_ZEROIZE`). Only the portable C code is built, on every
platform: no native backend is enabled.

## What is proved, and what is not

mlkem-native's README and `SOUNDNESS.md` describe the proofs; in short:

- **CBMC** proves, for all C code in `mlkem/src/` (the code vendored here),
  the absence of out-of-bounds memory access and of integer overflow and
  other undefined behaviour, and the coefficient bounds each function's
  contract states. The proofs run on all three parameter sets. They are
  bounded model checking against contracts, not a proof of functional
  correctness against FIPS 203; that is what the ACVP vectors below check.
- **HOL Light** proves the AArch64 and x86_64 assembly correct and
  constant-time. That assembly is **not** built here, so those proofs do
  not apply to this library.
- The proofs treat FIPS 202 and the RNG through their contracts. Here
  those are this library's Keccak (`src/core/common/hash/`, checked by
  `test_hash` against the FIPS 202 vectors) and RNG, which the proofs do
  not cover. The adapters keep to the contracts: no aliasing between
  inputs and outputs, and each function writes only its output and its
  context.
- The proofs are run with mlkem-native's CBMC configuration
  (`proofs/cbmc/mlkem_native_config_cbmc.h` upstream). It enables the
  key-generation pairwise consistency test and allocates the large
  temporaries through `MLK_CUSTOM_ALLOC`, which may fail, so that the
  error paths are proved too. This library's build uses neither: it
  allocates on the stack, which is the case of an allocation that
  succeeds, and skips the PCT. The other options set here change names
  and linkage, and replace FIPS 202, the RNG and zeroization by functions
  with the same contracts. None of them changes the proved code.
- Constant time: mlkem-native's C code is written to be constant-time and
  uses value barriers against compiler-introduced branches; it is not
  proved constant-time. This library checks it with ctgrind (below).

## How it is checked

- `tests/kat/test_kat_mlkem` runs the NIST ACVP vectors (key generation,
  encapsulation, decapsulation including implicit rejection, and the
  FIPS 203 section 7.2 / 7.3 input checks) through the public API.
- `tests/kat/test_kat_internal_api` runs the same key generation,
  encapsulation and modulus-check vectors through the deterministic entry
  points below.
- `tests/ct/test_ct` runs key generation, encapsulation and decapsulation
  under Valgrind with every random byte marked secret (ctgrind); all three
  parameter sets are in the CI gate, `tests/ct/ct_gate.txt`. With
  `PQC_ENABLE_CT_TESTING`, mlkem-native's own secret/public annotations
  (`MLK_CONFIG_CT_TESTING_ENABLED`) are active too.
- `test_kem` and the hybrids (ML-KEM-768+X25519, ML-KEM-1024+P256) round-trip it.

## Internal entry points

`mlkem.h` declares, for use inside the library (seed-format keys, tests):

- `pqc_mlkem_keygen_derand(params, pk, sk, coins)`: ML-KEM.KeyGen_internal
  with `coins = d || z` (64 bytes). FIPS 203 allows a decapsulation key to
  be stored as this seed; this regenerates (ek, dk) from it.
- `pqc_mlkem_encaps_derand(params, ct, ss, pk, m)`: ML-KEM.Encaps_internal
  with the 32-byte `m`, after the section 7.2 modulus check.

`pqc_mlkem_keygen` and `pqc_mlkem_encaps` are these with the bytes drawn by
`pqc_randombytes()` in one call (64 and 32 bytes). The mlkem-native API
also has `check_pk` and `check_sk` (the section 7.2 and 7.3 checks on
their own) should an import function need them.

## Rerunning the proofs

`.github/workflows/cbmc-native.yml` (manual and monthly) checks that
`mlkem-native/` is byte-for-byte the v2.1.0 release
(`vendor_mlkem.py --check`) and then runs mlkem-native's CBMC proofs from
that release in its Nix environment. To do the same by hand:

```sh
curl -L -o mlkem-native.tar.gz \
  https://codeload.github.com/pq-code-package/mlkem-native/tar.gz/refs/tags/v2.1.0
echo "ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598  mlkem-native.tar.gz" | sha256sum -c
tar xzf mlkem-native.tar.gz
python3 src/core/kem/mlkem/vendor_mlkem.py --check mlkem-native-2.1.0
cd mlkem-native-2.1.0
git init -q && git add -A    # the proof scripts expect a git work tree
nix develop .#cbmc --experimental-features 'nix-command flakes' --command \
  ./scripts/tests cbmc --mlkem-parameter-set ALL
```

The full run takes hours and several GB of memory per job; mlkem-native's
own CI uses 32 GB machines.

## Updating

Download the new release's archive, check it against the release page,
update the tag, commit and hash in `vendor_mlkem.py`, this file and the
CBMC workflow, run `python src/core/kem/mlkem/vendor_mlkem.py <extracted
directory>` from the repository root, and review the diff. Check
`mlkem_native_config.h` against the new release's
`mlkem/mlkem_native_config.h` and `FIPS202.md` for options or FIPS 202
functions that were added or changed. Then run `test_kat_mlkem`,
`test_kat_internal_api` and ctgrind.
