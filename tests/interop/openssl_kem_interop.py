#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Cross-check ML-KEM (FIPS 203) and its key encodings (RFC 9935) against
OpenSSL >= 3.5, in both directions, with keys exchanged as DER
SubjectPublicKeyInfo / PKCS#8 written and read by include/pqc/encoding.h.

For ML-KEM-512, -768 and -1024:

  A. keys made by libpqc, in each private-key form (seed, expanded, both):
     1. OpenSSL loads our PKCS#8 and derives the same SPKI as ours;
     2. OpenSSL encapsulates to our SPKI, libpqc decapsulates: same secret;
     3. libpqc encapsulates, OpenSSL decapsulates with our PKCS#8;
     4. a corrupted ciphertext gives the same implicit-rejection secret
        from both (FIPS 203 Algorithm 18, J(z || c)).
  B. keys made by OpenSSL, written in each of its output formats
     (seed-only, priv-only, seed-priv):
     5. libpqc reads the PKCS#8, reports the form, and re-encodes it to
        OpenSSL's exact bytes;
     6. libpqc reads OpenSSL's SPKI;
     7. encapsulation and decapsulation both ways, as in 2 to 4.

usage: openssl_kem_interop.py PATH_TO_pqc_kem_tool [--openssl PATH]
                              [--require-all]
Exit 0 if every check passes, 1 on any failure, 77 if OpenSSL lacks ML-KEM
or libpqc was built without it (CTest SKIP_RETURN_CODE). --require-all
makes a parameter set missing from the libpqc build a failure.
"""
import argparse
import os
import subprocess
import sys
import tempfile

ALGS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
OUR_FORMATS = ["seed", "expanded", "both"]
# OpenSSL's ml-kem.output_formats names -> RFC 9935 CHOICE
OSSL_FORMATS = [("seed-only", "seed"), ("priv-only", "expanded"),
                ("seed-priv", "both")]


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def last_line(r):
    out = (r.stdout + r.stderr).decode(errors="replace").strip().splitlines()
    return out[-1] if out else "exit %d" % r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tool")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--require-all", action="store_true")
    a = ap.parse_args()
    tool = os.path.abspath(a.tool)
    ossl = a.openssl

    probe = run([ossl, "list", "-kem-algorithms"])
    if probe.returncode != 0 or b"ML-KEM-768" not in probe.stdout:
        print("SKIP: %s has no ML-KEM (needs OpenSSL >= 3.5)" % ossl)
        return 77
    print(run([ossl, "version"]).stdout.decode().strip())

    failures = 0
    checks = 0
    skipped = []

    def check(ok, what, r=None):
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
        print("  [%s] %s%s" % ("PASS" if ok else "FAIL", what,
                               "" if ok or r is None else ": " + last_line(r)))
        return ok

    def same(p, q):
        with open(p, "rb") as f1, open(q, "rb") as f2:
            return f1.read() == f2.read()

    with tempfile.TemporaryDirectory() as d:
        def f(name):
            return os.path.join(d, name)

        def both_ways(label, spki, pkcs8):
            """OpenSSL <-> libpqc encapsulation with these key files."""
            r = run([ossl, "pkeyutl", "-encap", "-pubin", "-keyform", "DER",
                     "-inkey", spki, "-out", f("ct1"), "-secret", f("ss1")])
            if check(r.returncode == 0, "%s: OpenSSL encapsulates" % label, r):
                r = run([tool, "decaps", pkcs8, f("ct1"), f("ss1b")])
                check(r.returncode == 0 and same(f("ss1"), f("ss1b")),
                      "%s: OpenSSL encaps -> libpqc decaps, same secret" % label, r)
            r = run([tool, "encaps", spki, f("ct2"), f("ss2")])
            if check(r.returncode == 0, "%s: libpqc encapsulates" % label, r):
                r = run([ossl, "pkeyutl", "-decap", "-keyform", "DER",
                         "-inkey", pkcs8, "-in", f("ct2"), "-secret", f("ss2b")])
                check(r.returncode == 0 and same(f("ss2"), f("ss2b")),
                      "%s: libpqc encaps -> OpenSSL decaps, same secret" % label, r)
                # implicit rejection: flip one bit of the ciphertext
                ct = bytearray(open(f("ct2"), "rb").read())
                ct[len(ct) // 2] ^= 0x04
                open(f("ct3"), "wb").write(bytes(ct))
                r1 = run([tool, "decaps", pkcs8, f("ct3"), f("ss3")])
                r2 = run([ossl, "pkeyutl", "-decap", "-keyform", "DER",
                          "-inkey", pkcs8, "-in", f("ct3"), "-secret", f("ss3b")])
                check(r1.returncode == 0 and r2.returncode == 0 and
                      same(f("ss3"), f("ss3b")) and not same(f("ss3"), f("ss2")),
                      "%s: corrupted ciphertext, same rejection secret" % label,
                      r1 if r1.returncode else r2)

        for alg in ALGS:
            print(alg)
            # ---- A. libpqc's keys ----
            for fmt in OUR_FORMATS:
                r = run([tool, "keygen", alg, fmt, f("pk.der"), f("sk.der")])
                if r.returncode == 3 and not a.require_all:
                    print("  [SKIP] not in this build")
                    skipped.append(alg)
                    break
                if not check(r.returncode == 0, "libpqc keygen (%s)" % fmt, r):
                    continue
                r = run([ossl, "pkey", "-inform", "DER", "-in", f("sk.der"),
                         "-pubout", "-outform", "DER", "-out", f("pk2.der")])
                check(r.returncode == 0 and same(f("pk.der"), f("pk2.der")),
                      "OpenSSL reads our %s PKCS#8; its SPKI is ours" % fmt, r)
                both_ways("libpqc key, %s" % fmt, f("pk.der"), f("sk.der"))
            if alg in skipped:
                continue

            # ---- B. OpenSSL's keys ----
            r = run([ossl, "genpkey", "-algorithm", alg, "-out", f("o.pem")])
            if not check(r.returncode == 0, "OpenSSL genpkey", r):
                continue
            r = run([ossl, "pkey", "-in", f("o.pem"), "-pubout",
                     "-outform", "DER", "-out", f("opk.der")])
            check(r.returncode == 0, "OpenSSL writes its SPKI", r)
            r = run([tool, "encaps", f("opk.der"), f("ct0"), f("ss0")])
            check(r.returncode == 0, "libpqc reads OpenSSL's SPKI", r)
            for ofmt, ours in OSSL_FORMATS:
                osk = f("osk-%s.der" % ofmt)
                r = run([ossl, "pkey", "-in", f("o.pem"), "-outform", "DER",
                         "-out", osk, "-provparam",
                         "ml-kem.output_formats=" + ofmt])
                if not check(r.returncode == 0, "OpenSSL writes %s" % ofmt, r):
                    continue
                r = run([tool, "info", osk])
                got = r.stdout.decode().split()
                check(r.returncode == 0 and got == [alg, ours],
                      "libpqc reads OpenSSL %s as %s (got %s)" % (ofmt, ours, got), r)
                r = run([tool, "reencode", osk, ours, f("re.der")])
                check(r.returncode == 0 and same(osk, f("re.der")),
                      "libpqc re-encodes OpenSSL's %s byte for byte" % ofmt, r)
                both_ways("OpenSSL key, %s" % ofmt, f("opk.der"), osk)

    print("\n%d checks, %d failures, %d parameter sets skipped"
          % (checks, failures, len(skipped)))
    if failures:
        return 1
    return 77 if checks == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
