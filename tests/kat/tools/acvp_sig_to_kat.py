#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Convert NIST's ACVP ML-DSA / SLH-DSA vectors into tests/kat/*_acvp.txt.

    acvp_sig_to_kat.py mldsa  KEYGEN SIGGEN SIGVER SOURCE > mldsa_acvp.txt
    acvp_sig_to_kat.py slhdsa KEYGEN SIGGEN SIGVER SOURCE [--sigver-sets A,B]
        > slhdsa_acvp.txt

Inputs are internalProjection.json from usnistgov/ACVP-Server
gen-val/json-files/{ML-DSA,SLH-DSA}-{keyGen,sigGen,sigVer}-FIPS20{4,5}.
SOURCE is a provenance line copied into the header.

Converted, with the libpqc-dyber function each line is run through:

  - the "external" interface with "pure" pre-hash mode
    (pqc_sig_sign_ctx / pqc_sig_verify_ctx);
  - the "external" interface with "preHash" mode, i.e. HashML-DSA and
    HashSLH-DSA (pqc_sig_sign_prehash / pqc_sig_verify_prehash);
  - ML-DSA's "internal" interface with externalMu, which gives mu
    (pqc_sig_sign_mu / pqc_sig_verify_mu);
  - ML-DSA's "internal" interface without externalMu, which signs
    mu = SHAKE256(SHAKE256(pk, 64) || message, 64) -- FIPS 204 Algorithm 7
    step 6 on the message as given, with no M' formatting. This script
    computes that mu from the vector's pk and message and writes the line
    as an external-mu line, marked "internal" (pqc_sig_sign_mu /
    pqc_sig_verify_mu).

Not converted, and counted in the header: SLH-DSA's internal interface,
for which the library has no entry point.

SLH-DSA sigVer vectors carry whole signatures (8 to 50 KB each, about
10 MB as hex). --sigver-sets keeps only the named parameter sets, for both
the pure and the pre-hash groups; without it every set is kept.

One test per line, fields separated by spaces, hex, "-" for empty:

  keygen    ALG TCID RNG sha256(pk) sha256(sk)
  siggen    ALG TCID sk msg ctx RNG sha256(sig)
  sigver    ALG TCID pk msg ctx sig PASS
  siggen-ph ALG TCID sk msg ctx HASH RNG sha256(sig)
  sigver-ph ALG TCID pk msg ctx HASH sig PASS
  siggen-mu ALG TCID sk mu RNG sha256(sig) FROM
  sigver-mu ALG TCID pk mu sig PASS FROM

HASH is the ACVP name of the pre-hash function (SHA2-256, SHA2-512/224,
SHA3-384, SHAKE-128, ...). FROM is "external-mu" for ACVP externalMu
groups and "internal" for internal-interface groups whose mu this script
computed.

RNG is exactly what the library's RNG hook must hand out for that call:
ML-DSA key generation: xi (32 bytes); SLH-DSA key generation:
SK.seed || SK.prf || PK.seed; ML-DSA signing: rnd (zeros when
deterministic); SLH-DSA signing: opt_rand (PK.seed when deterministic).
"""
import collections
import hashlib
import json
import sys


def h(x):
    return hashlib.sha256(bytes.fromhex(x)).hexdigest()


def f(x):
    return x if x else "-"


def internal_mu(pk, message):
    tr = hashlib.shake_256(bytes.fromhex(pk)).digest(64)
    return hashlib.shake_256(tr + bytes.fromhex(message)).hexdigest(64).upper()


def main():
    scheme = sys.argv[1]
    kg, sg, sv = (json.load(open(p)) for p in sys.argv[2:5])
    source = sys.argv[5]
    keep_sets = None
    if len(sys.argv) > 7 and sys.argv[6] == "--sigver-sets":
        keep_sets = set(sys.argv[7].split(","))

    skipped = collections.Counter()
    converted = collections.Counter()
    lines = []

    for g in kg["testGroups"]:
        alg = g["parameterSet"]
        for t in g["tests"]:
            if scheme == "mldsa":
                rng = t["seed"]
            else:
                rng = t["skSeed"] + t["skPrf"] + t["pkSeed"]
            lines.append(f"keygen {alg} {t['tcId']} {rng} {h(t['pk'])} {h(t['sk'])}")
            converted["keyGen"] += 1

    def mode(g, what):
        """'pure', 'ph', 'mu', 'internal', or None (not converted)."""
        iface, pre = g.get("signatureInterface"), g.get("preHash")
        if g.get("externalMu"):
            return "mu"
        if iface == "internal":
            if scheme == "mldsa":
                return "internal"
            skipped[what + " internal interface"] += len(g["tests"])
            return None
        if pre == "pure":
            return "pure"
        if pre == "preHash":
            return "ph"
        skipped[what + " preHash=" + str(pre)] += len(g["tests"])
        return None

    def signing_rng(g, t):
        if scheme == "mldsa":
            return "00" * 32 if g["deterministic"] else t["rnd"]
        n = len(t["sk"]) // 8          # sk = 4n bytes
        return t["sk"][4 * n:6 * n] if g["deterministic"] else t["additionalRandomness"]

    for g in sg["testGroups"]:
        m = mode(g, "sigGen")
        if m is None:
            continue
        alg = g["parameterSet"]
        for t in g["tests"]:
            rng = signing_rng(g, t)
            ctx = f(t.get("context", ""))
            if m == "pure":
                lines.append(f"siggen {alg} {t['tcId']} {t['sk']} {f(t['message'])} "
                             f"{ctx} {rng} {h(t['signature'])}")
            elif m == "ph":
                lines.append(f"siggen-ph {alg} {t['tcId']} {t['sk']} {f(t['message'])} "
                             f"{ctx} {t['hashAlg']} {rng} {h(t['signature'])}")
            elif m == "mu":
                lines.append(f"siggen-mu {alg} {t['tcId']} {t['sk']} {t['mu']} "
                             f"{rng} {h(t['signature'])} external-mu")
            else:
                mu = internal_mu(t["pk"], t["message"])
                lines.append(f"siggen-mu {alg} {t['tcId']} {t['sk']} {mu} "
                             f"{rng} {h(t['signature'])} internal")
            converted["sigGen " + m] += 1

    for g in sv["testGroups"]:
        m = mode(g, "sigVer")
        if m is None:
            continue
        alg = g["parameterSet"]
        if keep_sets is not None and alg not in keep_sets:
            skipped["sigVer outside the kept parameter sets"] += len(g["tests"])
            continue
        for t in g["tests"]:
            ok = int(bool(t["testPassed"]))
            ctx = f(t.get("context", ""))
            if m == "pure":
                lines.append(f"sigver {alg} {t['tcId']} {t['pk']} {f(t['message'])} "
                             f"{ctx} {t['signature']} {ok}")
            elif m == "ph":
                lines.append(f"sigver-ph {alg} {t['tcId']} {t['pk']} {f(t['message'])} "
                             f"{ctx} {t['hashAlg']} {t['signature']} {ok}")
            elif m == "mu":
                lines.append(f"sigver-mu {alg} {t['tcId']} {t['pk']} {t['mu']} "
                             f"{t['signature']} {ok} external-mu")
            else:
                mu = internal_mu(t["pk"], t["message"])
                lines.append(f"sigver-mu {alg} {t['tcId']} {t['pk']} {mu} "
                             f"{t['signature']} {ok} internal")
            converted["sigVer " + m] += 1

    name = "ML-DSA (FIPS 204)" if scheme == "mldsa" else "SLH-DSA (FIPS 205)"
    print(f"# {name} known-answer vectors from NIST ACVP")
    print("# " + source)
    print("# Generated by tests/kat/tools/acvp_sig_to_kat.py; see that file")
    print("# for the line format.")
    for k, v in sorted(converted.items()):
        print(f"# converted: {v} {k} vectors")
    for k, v in sorted(skipped.items()):
        print(f"# not converted: {v} {k} vectors")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
