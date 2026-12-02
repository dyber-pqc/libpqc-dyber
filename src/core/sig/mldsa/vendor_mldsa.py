"""Vendor mldsa-native v2.1.0 into src/core/sig/mldsa/mldsa-native.

Run from the repository root:
    python src/core/sig/mldsa/vendor_mldsa.py <extracted mldsa-native-2.1.0 directory>
    python src/core/sig/mldsa/vendor_mldsa.py --check <extracted directory>

Source: https://github.com/pq-code-package/mldsa-native, tag v2.1.0
(commit c9999d77599a9f0f0281ad745ad59a83f177b22c, released 2026-11-26),
archive https://codeload.github.com/pq-code-package/mldsa-native/tar.gz/refs/tags/v2.1.0,
SHA-256 6983c47f9df878dc327d09bf512ccbf092b8077f8dcde8c7c4c43935f5220a5f.
Licence: Apache-2.0 OR ISC OR MIT (mldsa/*; see LICENSE).

The files are copied unmodified, so that the CBMC proofs upstream ran are
proofs about exactly this code. Everything libpqc-dyber needs to change is
done through mldsa-native's documented configuration options, in
../mldsa_native_config.h and the FIPS 202 adapters next to it.

What is copied: mldsa/mldsa_native.c (the single-compilation-unit wrapper),
mldsa/mldsa_native.h (the API) and mldsa/src/ without src/native/ (the
assembly and intrinsics backends, which are not built) and src/fips202/
(replaced by the library's Keccak through MLD_CONFIG_FIPS202_CUSTOM_HEADER).

--check compares the vendored tree with an extracted archive instead of
writing it, and fails if any file differs or is missing (line endings are
normalised first, since git may check files out with CRLF on Windows). CI
uses it before rerunning the upstream CBMC proofs.
"""
import os
import shutil
import sys

DST = 'src/core/sig/mldsa/mldsa-native'
SKIP_DIRS = {'native', 'fips202'}


def wanted(src):
    """(relative path in the archive, relative path in DST) for every file."""
    out = [('LICENSE', 'LICENSE'),
           ('mldsa/mldsa_native.c', 'mldsa_native.c'),
           ('mldsa/mldsa_native.h', 'mldsa_native.h')]
    base = os.path.join(src, 'mldsa', 'src')
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        if os.path.isdir(p):
            if name not in SKIP_DIRS:
                sys.exit(f'unexpected directory mldsa/src/{name}: review the release')
            continue
        if name.endswith(('.c', '.h', '.inc')):
            out.append((f'mldsa/src/{name}', f'src/{name}'))
    return out


def read(p):
    with open(p, 'rb') as f:
        return f.read().replace(b'\r\n', b'\n')


def main():
    args = sys.argv[1:]
    check = bool(args) and args[0] == '--check'
    if check:
        args = args[1:]
    if len(args) != 1:
        sys.exit(__doc__)
    src = args[0]
    files = wanted(src)

    if check:
        bad = 0
        expect = {d for _, d in files}
        for s, d in files:
            dp = os.path.join(DST, d)
            if not os.path.exists(dp):
                print(f'missing: {d}')
                bad += 1
            elif read(os.path.join(src, s)) != read(dp):
                print(f'differs from upstream: {d}')
                bad += 1
        for root, _, names in os.walk(DST):
            for n in names:
                rel = os.path.relpath(os.path.join(root, n), DST).replace(os.sep, '/')
                if rel not in expect:
                    print(f'not in upstream: {rel}')
                    bad += 1
        if bad:
            sys.exit(f'{bad} file(s) differ from mldsa-native v2.1.0')
        print(f'{len(files)} files identical to mldsa-native v2.1.0')
        return

    if os.path.isdir(DST):
        shutil.rmtree(DST)
    for s, d in files:
        dp = os.path.join(DST, d)
        os.makedirs(os.path.dirname(dp), exist_ok=True)
        with open(dp, 'wb') as f:
            f.write(read(os.path.join(src, s)))
    print(f'wrote {len(files)} files to {DST}')


if __name__ == '__main__':
    main()
