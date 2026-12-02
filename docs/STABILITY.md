# API, ABI and format stability

This is what libpqc-dyber promises to keep stable between releases, and
how changes are versioned. CI enforces the ABI part (`.github/workflows/abi.yml`).

## Versions

Versions are `MAJOR.MINOR.PATCH` ([Semantic Versioning](https://semver.org)).
The library is pre-1.0, so the rules below use the 0.x convention:

| Change | Before 1.0 | From 1.0 |
|---|---|---|
| Bug or security fix, no interface change | patch (0.3.1 → 0.3.2) | patch |
| New function, algorithm or parameter set | patch or minor | minor |
| Incompatible API or ABI change | minor (0.3.x → 0.4.0) | major |
| Change to the encoding of keys, ciphertexts or signatures | minor, unless it is a security or conformance fix (see below) | major, same exception |

## What is covered

- **API:** the declarations in `include/pqc/*.h`. Anything else (the
  `src/` tree, internal headers, symbols not marked `PQC_API`) can change
  in any release.
- **ABI:** the exported symbols of `libpqc` and the types they use. The
  ABI check compares each pull request with the latest release, and fails
  on an incompatible change unless `VERSION` has the bump the table requires.
- **SONAME:** `libpqc.so.<MAJOR>`. It changes with the major version.
- **Algorithm names:** the strings accepted by `pqc_kem_new()` and
  `pqc_sig_new()` are stable. A name is never reused for a different
  algorithm or parameter set.
- **Encodings:** keys, ciphertexts and signatures follow the
  specification each algorithm cites (FIPS 203/204/205, RFC 8554, RFC 8391,
  the HQC, BIKE and FrodoKEM specifications).

## Exceptions: security and conformance fixes

When an algorithm turns out not to implement its specification, or to be
insecure, it is fixed in a patch release, even though its encodings
change. Existing keys must then be regenerated. That happened twice:

- HQC in 0.3.1;
- XMSS in 0.3.2 (68-byte public keys).

Each such release says so first in its notes and CHANGELOG, under
"Breaking changes", and in a GitHub Security Advisory.

## Experimental algorithms

Algorithms that are hidden unless the caller opts in with
`pqc_set_experimental(1)` have no stability guarantee. Their names stay
reserved; everything else about them can change in any release. When one
is verified against its official known-answer tests and leaves the
experimental gate, the rules above apply to it from that release on.

## Deprecation

A function or algorithm to be removed is first marked deprecated in the
header, with the release that will remove it. It is removed no earlier
than the next minor release (before 1.0) or major release (from 1.0).

## Security support

The latest minor release line gets security fixes. While the major
version is 0, that is the only supported line. See [SECURITY.md](../SECURITY.md).
