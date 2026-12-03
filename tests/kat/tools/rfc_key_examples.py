#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""
Extract the example keys of the IETF LAMPS key-format RFCs into
tests/kat/key_encoding_rfc.txt, for tests/kat/test_kat_key_encoding.c.

  RFC 9935  ML-KEM in X.509     https://www.rfc-editor.org/rfc/rfc9935.txt
  RFC 9881  ML-DSA in X.509     https://www.rfc-editor.org/rfc/rfc9881.txt
  RFC 9909  SLH-DSA in X.509    https://www.rfc-editor.org/rfc/rfc9909.txt

usage: rfc_key_examples.py rfc9935.txt rfc9881.txt rfc9909.txt > key_encoding_rfc.txt

Every PEM "PRIVATE KEY" and "PUBLIC KEY" block in Appendix C is taken
(certificates are not). Output, one key per line:

  spki  ALG -        DER_HEX      a SubjectPublicKeyInfo
  pkcs8 ALG FORMAT   DER_HEX      a OneAsymmetricKey; FORMAT is seed,
                                  expanded or both, read here from the tag
                                  of the privateKey CHOICE
  bad   ALG N        DER_HEX      example N of the "inconsistent seed and
                                  expanded private keys" section (C.4),
                                  which a decoder must reject

ALG comes from the OID. This parser is deliberately separate from the C
one, so that the test compares two readings of the same bytes.
"""
import base64
import hashlib
import re
import sys

OIDS = {
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
for i, (h, s) in enumerate((h, s) for h in ("SHA2", "SHAKE")
                           for s in ("128s", "128f", "192s", "192f", "256s", "256f")):
    OIDS["2.16.840.1.101.3.4.3.%d" % (20 + i)] = "SLH-DSA-%s-%s" % (h, s)


def tlv(b, i):
    tag = b[i]
    n = b[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[j:j + k], "big")
        j += k
    return tag, b[j:j + n], j + n


def oid_str(c):
    arcs = [c[0] // 40, c[0] % 40]
    v = 0
    for x in c[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(v)
            v = 0
    return ".".join(map(str, arcs))


def classify(der, private):
    tag, body, end = tlv(der, 0)
    assert tag == 0x30 and end == len(der)
    i = 0
    if private:
        _, _, i = tlv(body, i)                  # version
    _, algid, i = tlv(body, i)
    t, oid, _ = tlv(algid, 0)
    assert t == 0x06
    alg = OIDS[oid_str(oid)]
    if not private:
        return alg, "-"
    t, priv, i = tlv(body, i)
    assert t == 0x04
    if alg.startswith("SLH-DSA"):
        return alg, "expanded"
    return alg, {0x80: "seed", 0x04: "expanded", 0x30: "both"}[priv[0]]


def main():
    print("# Example keys from the appendices of RFC 9935 (ML-KEM), RFC 9881")
    print("# (ML-DSA) and RFC 9909 (SLH-DSA), extracted by")
    print("# tests/kat/tools/rfc_key_examples.py (see it for the line format).")
    for path in sys.argv[1:]:
        text = open(path, "rb").read()
        num = re.search(rb"Request for Comments: (\d+)", text).group(1).decode()
        print("# https://www.rfc-editor.org/rfc/rfc%s.txt sha256 %s"
              % (num, hashlib.sha256(text).hexdigest()))
    for path in sys.argv[1:]:
        lines = open(path, encoding="utf-8-sig").read().splitlines()
        section = ""
        bad = 0
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"^(Appendix [A-Z]|[A-Z]\.[\d.]+)\s", line)
            if m:
                section = m.group(1)
            m = re.match(r"^\s*-----BEGIN (PRIVATE KEY|PUBLIC KEY)-----", line)
            if m and section.startswith("C"):
                kind = m.group(1)
                b64 = ""
                i += 1
                while "-----END" not in lines[i]:
                    b64 += lines[i].strip()
                    i += 1
                der = base64.b64decode(b64, validate=True)
                alg, fmt = classify(der, kind == "PRIVATE KEY")
                if kind == "PUBLIC KEY":
                    print("spki %s - %s" % (alg, der.hex()))
                elif section.startswith("C.4"):
                    bad += 1
                    print("bad %s %d %s" % (alg, bad, der.hex()))
                else:
                    print("pkcs8 %s %s %s" % (alg, fmt, der.hex()))
            i += 1


if __name__ == "__main__":
    main()
