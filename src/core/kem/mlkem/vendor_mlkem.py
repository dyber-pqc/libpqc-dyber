"""Vendor mlkem-native v2.1.0 into src/core/kem/mlkem/mlkem-native.

Run from the repository root:
    python src/core/kem/mlkem/vendor_mlkem.py <extracted mlkem-native-2.1.0 directory>
    python src/core/kem/mlkem/vendor_mlkem.py --check <extracted directory>

Source: https://github.com/pq-code-package/mlkem-native, tag v2.1.0
(commit 4d69d6b0358e678e3a694ea1bb8404a41770f68e, released 2026-11-26),
archive https://codeload.github.com/pq-code-package/mlkem-native/tar.gz/refs/tags/v2.1.0,
SHA-256 ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598.
Licence: Apache-2.0 OR ISC OR MIT (mlkem/*; see LICENSE).

The files are copied unmodified, so that the CBMC proofs upstream ran are
proofs about exactly this code. Everything libpqc-dyber needs to change is
done through mlkem-native's documented configuration options, in
../mlkem_native_config.h and the FIPS 202 adapters next to it.

What is copied: mlkem/mlkem_native.c (the single-compilation-unit wrapper),
mlkem/mlkem_native.h (the API) and mlkem/src/ without src/native/ (the
assembly and intrinsics backends, which are not built) and src/fips202/
(replaced by the library's Keccak through MLK_CONFIG_FIPS202_CUSTOM_HEADER).

--check compares the vendored tree with an extracted archive instead of
writing it, and fails if any file differs or is missing (line endings are
normalised first, since git may check files out with CRLF on Windows). CI
uses it before rerunning the upstream CBMC proofs.
"""
import os
import shutil
import sys

DST = 'src/core/kem/mlkem/mlkem-native'
SKIP_DIRS = {'native', 'fips202'}


def wanted(src):
    """(relative path in the archive, relative path in DST) for every file."""
    out = [('LICENSE', 'LICENSE'),
           ('mlkem/mlkem_native.c', 'mlkem_native.c'),
           ('mlkem/mlkem_native.h', 'mlkem_native.h')]
    base = os.path.join(src, 'mlkem', 'src')
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        if os.path.isdir(p):
            if name not in SKIP_DIRS:
                sys.exit(f'unexpected directory mlkem/src/{name}: review the release')
            continue
        if name.endswith(('.c', '.h', '.inc')):
            out.append((f'mlkem/src/{name}', f'src/{name}'))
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
            sys.exit(f'{bad} file(s) differ from mlkem-native v2.1.0')
        print(f'{len(files)} files identical to mlkem-native v2.1.0')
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
