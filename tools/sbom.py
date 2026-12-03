#!/usr/bin/env python3
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Write an SPDX 2.3 SBOM (JSON) for the libpqc-dyber source release.

Usage: python tools/sbom.py [OUTPUT] (default: libpqc-dyber-<VERSION>.spdx.json)

Generic SBOM scanners find packages through manifests (package.json,
Cargo.lock, ...), so they miss C code that is vendored or adapted from
other projects. This lists:

  - libpqc-dyber itself, at the version in VERSION, with an SPDX package
    verification code over every file under src/ and include/;
  - each component in third_party.json, with a verification code over its
    files, its licence and where it came from, related to libpqc-dyber by
    CONTAINS (vendored) or DEPENDS_ON (adapted, noted in its comment).

The release workflow attaches the result to each GitHub release.
"""

import datetime
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def files_under(paths):
    out = []
    for p in paths:
        p = ROOT / p
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            out.extend(f for f in sorted(p.rglob("*")) if f.is_file())
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def verification_code(files):
    """SPDX package verification code: SHA-1 over sorted file SHA-1s."""
    sha1s = sorted(hashlib.sha1(f.read_bytes()).hexdigest() for f in files)
    return hashlib.sha1("".join(sha1s).encode()).hexdigest()


def spdx_id(name):
    return "SPDXRef-" + "".join(c if c.isalnum() or c in ".-" else "-" for c in name)


def git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                       text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def main():
    version = (ROOT / "VERSION").read_text(encoding="ascii").strip()
    out = sys.argv[1] if len(sys.argv) > 1 else "libpqc-dyber-%s.spdx.json" % version
    third = json.loads((ROOT / "third_party.json").read_text(encoding="utf-8"))

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    commit = git_commit()
    main_id = "SPDXRef-Package-libpqc-dyber"
    main_files = files_under(["src", "include"])
    packages = [{
        "SPDXID": main_id,
        "name": "libpqc-dyber",
        "versionInfo": version,
        "supplier": "Organization: Dyber, Inc.",
        "downloadLocation": "git+https://github.com/dyber-pqc/libpqc-dyber@v%s" % version,
        "homepage": "https://github.com/dyber-pqc/libpqc-dyber",
        "licenseConcluded": "Apache-2.0 OR MIT",
        "licenseDeclared": "Apache-2.0 OR MIT",
        "copyrightText": "Copyright (c) 2024-2026 Dyber, Inc.",
        "filesAnalyzed": False,
        "externalRefs": [{
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:github/dyber-pqc/libpqc-dyber@v%s" % version,
        }],
        "packageVerificationCode": {"packageVerificationCodeValue": verification_code(main_files)},
    }]
    if commit:
        packages[0]["sourceInfo"] = "built from git commit %s" % commit
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT",
                      "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": main_id}]

    for c in third["components"]:
        files = files_under(c["paths"])
        if not files:
            raise SystemExit("third_party.json: no files at %s" % c["paths"])
        cid = spdx_id("Package-" + c["name"])
        packages.append({
            "SPDXID": cid,
            "name": c["name"],
            "versionInfo": c.get("version", "NOASSERTION"),
            "supplier": "Organization: %s" % c.get("supplier", "NOASSERTION"),
            "downloadLocation": c.get("download", "NOASSERTION"),
            "licenseConcluded": c["license"],
            "licenseDeclared": c["license"],
            "copyrightText": "NOASSERTION",
            "filesAnalyzed": False,
            "packageVerificationCode": {"packageVerificationCodeValue": verification_code(files)},
            "comment": "%s in libpqc-dyber at %s" % (c["relationship"], ", ".join(c["paths"])),
        })
        relationships.append({
            "spdxElementId": main_id,
            "relationshipType": "CONTAINS" if c["relationship"] == "vendored" else "DEPENDS_ON",
            "relatedSpdxElement": cid,
        })

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "libpqc-dyber-%s" % version,
        "documentNamespace": "https://github.com/dyber-pqc/libpqc-dyber/spdx/%s-%s"
                             % (version, uuid.uuid4()),
        "creationInfo": {
            "created": now,
            "creators": ["Organization: Dyber, Inc.", "Tool: libpqc-dyber-tools-sbom.py"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    if any(c["license"].startswith("LicenseRef-") for c in third["components"]):
        doc["hasExtractedLicensingInfos"] = [{
            "licenseId": "LicenseRef-Public-Domain",
            "extractedText": "Dedicated to the public domain by its authors.",
            "name": "Public Domain",
        }]

    with open(out, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=2)
        f.write("\n")
    print("wrote %s: %d packages" % (out, len(packages)))


if __name__ == "__main__":
    main()
