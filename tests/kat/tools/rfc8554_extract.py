#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Extract the RFC 8554 Appendix F test cases into tests/kat/lms_rfc8554.txt.

Usage: rfc8554_extract.py rfc8554.txt > tests/kat/lms_rfc8554.txt

The input is the plain-text RFC from
https://www.rfc-editor.org/rfc/rfc8554.txt. Appendix F lists each value as
"name  hex", continued on following lines, and states that concatenating
the values of a public key or signature gives that public key or signature.
This script does exactly that: within each "Test Case N <part>" section it
concatenates every lowercase hex token, ignoring labels, "#" comments, the
ASCII rendering after "|" in the message, and page headers and footers.
"""

import re
import sys

HEADER = re.compile(r"^   Test Case (\d) (Public Key|Message|Signature|Private Key)\s*$")
HEX = re.compile(r"^(?:[0-9a-f]{2})+$")
PAGE = re.compile(r"^(McGrew, et al\.|RFC 8554 )")


def extract(lines):
    start = next(i for i, l in enumerate(lines) if l.startswith("Appendix F.  Test Cases"))
    end = next(i for i in range(start, len(lines))
               if lines[i].startswith("Acknowledgements") or lines[i].startswith("Authors' Addresses"))
    sections, key = {}, None
    for line in lines[start:end]:
        m = HEADER.match(line)
        if m:
            key = "tc%s_%s" % (m.group(1), m.group(2).lower().replace(" ", "_"))
            sections[key] = []
            continue
        if key is None or PAGE.match(line):
            continue
        line = line.split("|", 1)[0].split("#", 1)[0]
        sections[key].extend(t for t in line.split() if HEX.match(t))
    return {k: "".join(v) for k, v in sections.items()}


def main():
    with open(sys.argv[1], encoding="ascii") as f:
        lines = f.read().splitlines()
    out = extract(lines)
    # Test Case 2's private key section lists the top-level SEED and I,
    # then the second-level SEED and I (32 + 16 + 32 + 16 bytes).
    sk = out.pop("tc2_private_key")
    assert len(sk) == 2 * 96, len(sk)
    out["tc2_level2_seed"] = sk[96:160]
    out["tc2_level2_i"] = sk[160:192]
    for k in ("tc1_public_key", "tc1_message", "tc1_signature",
              "tc2_public_key", "tc2_message", "tc2_signature",
              "tc2_level2_seed", "tc2_level2_i"):
        print("%s = %s" % (k, out[k]))


if __name__ == "__main__":
    main()
