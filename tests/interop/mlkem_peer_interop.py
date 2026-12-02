#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Cross-check ML-KEM (FIPS 203), including the 64-byte seed private key
(d || z, FIPS 203 section 7.1), against an independent implementation
driven through a small command-line "peer":

  tests/interop/go/mlkem_go.go      Go's crypto/mlkem (Go >= 1.24)
  tests/interop/liboqs/oqs_kem.c    liboqs's OQS_KEM_* (>= 0.12)

The peer implements

  PEER keygen ALG SEED_OUT PK_OUT        a random key pair, as its seed
  PEER pk     ALG SEED_IN  PK_OUT        the public key of a seed
  PEER encaps ALG PK_IN    CT_OUT SS_OUT
  PEER decaps ALG SEED_IN  CT_IN  SS_OUT

exiting 1 when it rejects an input. For each parameter set, ROUNDS times:

  1. the peer's random seed expands to the same public key in libpqc
     (pqc_kem_keygen_from_seed);
  2. the peer encapsulates, libpqc decapsulates: same shared secret;
  3. libpqc encapsulates, the peer decapsulates: same shared secret;
  4. a corrupted ciphertext gives the same implicit-rejection secret;
  5. a seed from libpqc's own key generation (written beside its PKCS#8)
     gives the peer the public key in libpqc's SubjectPublicKeyInfo;

and once: an encapsulation key with a coefficient >= q is rejected by
both (FIPS 203 section 7.2).

usage: mlkem_peer_interop.py PQC_KEM_TOOL --peer PEER_EXECUTABLE
                             [--peer-name NAME]
                             --algs ML-KEM-768,ML-KEM-1024 [--rounds N]
Exit 0 if every check passes, 1 on any failure.
"""
import argparse
import os
import subprocess
import sys
import tempfile


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def last_line(r):
    out = (r.stdout + r.stderr).decode(errors="replace").strip().splitlines()
    return out[-1] if out else "exit %d" % r.returncode


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tool")
    ap.add_argument("--peer", required=True)
    ap.add_argument("--peer-name", default="peer")
    ap.add_argument("--algs", required=True)
    ap.add_argument("--rounds", type=int, default=5)
    a = ap.parse_args()
    tool = os.path.abspath(a.tool)
    peer = [a.peer]
    name = a.peer_name

    failures = 0
    checks = 0

    def check(ok, what, r=None):
        nonlocal failures, checks
        checks += 1
        if not ok:
            failures += 1
            print("  [FAIL] %s%s" % (what, "" if r is None else ": " + last_line(r)))
        return ok

    with tempfile.TemporaryDirectory() as d:
        def f(n):
            return os.path.join(d, n)

        def rd(n):
            with open(f(n), "rb") as fh:
                return fh.read()

        for alg in a.algs.split(","):
            print(alg)
            before = (checks, failures)
            for i in range(a.rounds):
                # 1. the peer's seed, expanded by libpqc
                r = run(peer + ["keygen", alg, f("seed"), f("pk_peer")])
                if not check(r.returncode == 0, "%s keygen" % name, r):
                    break
                r = run([tool, "seedkeys", alg, f("seed"), f("pk"), f("sk")])
                if not check(r.returncode == 0, "libpqc keygen_from_seed", r):
                    break
                check(rd("pk") == rd("pk_peer"),
                      "round %d: %s seed -> same public key in libpqc" % (i, name))
                # 2. peer encaps -> libpqc decaps
                r = run(peer + ["encaps", alg, f("pk_peer"), f("ct1"), f("ss1")])
                if check(r.returncode == 0, "%s encaps" % name, r):
                    r = run([tool, "decaps-raw", alg, f("sk"), f("ct1"), f("ss1b")])
                    check(r.returncode == 0 and rd("ss1") == rd("ss1b"),
                          "round %d: %s encaps -> libpqc decaps" % (i, name), r)
                # 3. libpqc encaps -> peer decaps
                r = run([tool, "encaps-raw", alg, f("pk"), f("ct2"), f("ss2")])
                if check(r.returncode == 0, "libpqc encaps", r):
                    r = run(peer + ["decaps", alg, f("seed"), f("ct2"), f("ss2b")])
                    check(r.returncode == 0 and rd("ss2") == rd("ss2b"),
                          "round %d: libpqc encaps -> %s decaps" % (i, name), r)
                    # 4. implicit rejection
                    ct = bytearray(rd("ct2"))
                    ct[(37 * i + 5) % len(ct)] ^= 1 << (i % 8)
                    open(f("ct3"), "wb").write(bytes(ct))
                    r1 = run([tool, "decaps-raw", alg, f("sk"), f("ct3"), f("ss3")])
                    r2 = run(peer + ["decaps", alg, f("seed"), f("ct3"), f("ss3b")])
                    check(r1.returncode == 0 and r2.returncode == 0 and
                          rd("ss3") == rd("ss3b") and rd("ss3") != rd("ss2"),
                          "round %d: corrupted ciphertext, same rejection secret" % i,
                          r1 if r1.returncode else r2)
                # 5. libpqc's seed (and SPKI) -> peer
                r = run([tool, "keygen", alg, "seed", f("spki.der"), f("p8.der"),
                         f("seed2")])
                if check(r.returncode == 0, "libpqc keygen", r):
                    r = run(peer + ["pk", alg, f("seed2"), f("pk2")])
                    pk2 = rd("pk2") if r.returncode == 0 else b""
                    check(r.returncode == 0 and len(pk2) > 0 and
                          rd("spki.der").endswith(pk2) and
                          len(rd("spki.der")) - len(pk2) in (22, 24),
                          "round %d: libpqc seed -> %s gives the SPKI's key"
                          % (i, name), r)
                    r = run(peer + ["encaps", alg, f("pk2"), f("ct4"), f("ss4")])
                    if check(r.returncode == 0, "%s encaps" % name, r):
                        r = run([tool, "decaps", f("p8.der"), f("ct4"), f("ss4b")])
                        check(r.returncode == 0 and rd("ss4") == rd("ss4b"),
                              "round %d: %s encaps -> libpqc decaps from PKCS#8"
                              % (i, name), r)

            # an ek failing the modulus check is rejected by both
            pk = bytearray(rd("pk"))
            pk[0] = 0xFF
            pk[1] |= 0x0F
            open(f("badpk"), "wb").write(bytes(pk))
            r1 = run(peer + ["encaps", alg, f("badpk"), f("ct5"), f("ss5")])
            r2 = run([tool, "encaps-raw", alg, f("badpk"), f("ct5"), f("ss5")])
            check(r1.returncode == 1 and r2.returncode == 1,
                  "both reject an ek with a coefficient >= q (%s %d, libpqc %d)"
                  % (name, r1.returncode, r2.returncode))
            c, fl = checks - before[0], failures - before[1]
            print("  %d checks, %d failures" % (c, fl))

    print("\n%s: %d checks, %d failures" % (name, checks, failures))
    return 1 if failures or checks == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
