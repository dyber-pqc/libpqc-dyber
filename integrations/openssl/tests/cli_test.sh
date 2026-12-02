#!/usr/bin/env bash
# libpqc-dyber OpenSSL 3.x Provider — openssl command-line tests
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# usage: cli_test.sh MODULES_DIR [OPENSSL]
#
# Drives the provider through the openssl command line:
#
#   ours     openssl -provider pqc_provider -provider base: only our
#            implementation of the algorithms is loaded (base supplies
#            PEM <-> DER and nothing else)
#   openssl  openssl -provider default: OpenSSL's own implementation
#            (3.5+), used to cross-check ours in both directions
#   both     both providers loaded; ours selected with -propquery
#
# For ML-KEM, ML-DSA and SLH-DSA: genpkey, pkey (-pubout, -text, DER),
# pkeyutl -sign/-verify (-rawin), pkeyutl -encap/-decap (OpenSSL 3.5+;
# 3.0-3.4 have no CLI for KEMs, test_openssl_provider covers them there),
# and a self-signed X.509 certificate made and verified with req/verify.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
MODDIR=${1:?usage: cli_test.sh MODULES_DIR [OPENSSL]}
OPENSSL=${2:-openssl}
export OPENSSL_MODULES="$MODDIR"
# Make sure no system configuration loads other providers behind our back.
export OPENSSL_CONF=/dev/null

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cd "$W" || exit 1

pass=0
fail=0
ok()   { pass=$((pass + 1)); }
bad()  { fail=$((fail + 1)); echo "FAIL: $*" >&2; }
check() { # check DESCRIPTION COMMAND...
    local d=$1; shift
    if "$@" >"$W/out" 2>&1; then ok; else bad "$d"; sed 's/^/    /' "$W/out" >&2; fi
}
check_fails() {
    local d=$1; shift
    if "$@" >"$W/out" 2>&1; then bad "$d (unexpectedly succeeded)"; else ok; fi
}

# The provider options go right after the subcommand: some commands
# (verify) take file names last.
ours()   { local c=$1; shift; "$OPENSSL" "$c" -provider pqc_provider -provider base "$@"; }
theirs() { local c=$1; shift; "$OPENSSL" "$c" -provider default "$@"; }
both()   { local c=$1; shift; "$OPENSSL" "$c" -provider pqc_provider -provider default \
               -propquery "?provider=libpqc-dyber" "$@"; }

"$OPENSSL" version
ours list -providers
check "provider loads" ours list -providers
if ! ours list -providers | grep -q "pqc_provider"; then
    bad "pqc_provider not listed"
fi

HAVE_ENCAP=0
"$OPENSSL" pkeyutl -help 2>&1 | grep -q -- "-encap" && HAVE_ENCAP=1
CROSS=0
theirs list -kem-algorithms 2>/dev/null | grep -q "ML-KEM-768" && CROSS=1
echo "pkeyutl -encap/-decap: $HAVE_ENCAP; OpenSSL's own ML-KEM/ML-DSA/SLH-DSA: $CROSS"

KEMS="ML-KEM-512 ML-KEM-768 ML-KEM-1024"
SIGS="ML-DSA-44 ML-DSA-65 ML-DSA-87"
for h in SHA2 SHAKE; do
    for s in 128s 128f 192s 192f 256s 256f; do
        SIGS="$SIGS SLH-DSA-$h-$s"
    done
done

for alg in $KEMS $SIGS; do
    ours list -key-managers | grep -q "$alg" || bad "$alg not listed by openssl list -key-managers"
done

printf 'post-quantum message\n' >msg
printf 'another message\n' >msg2

# ---------------------------------------------------------------------------
# Our provider alone
# ---------------------------------------------------------------------------
for alg in $KEMS $SIGS; do
    check "$alg: genpkey" ours genpkey -algorithm "$alg" -out "$alg.key"
    check "$alg: pkey -pubout" ours pkey -in "$alg.key" -pubout -out "$alg.pub"
    check "$alg: PEM labels" grep -q "BEGIN PRIVATE KEY" "$alg.key"
    check "$alg: pkey -text" ours pkey -in "$alg.key" -text -noout
    grep -q "^$alg Private-Key:" "$W/out" || bad "$alg: pkey -text header"
    check "$alg: pkey -pubin -text" ours pkey -pubin -in "$alg.pub" -text -noout
    check "$alg: DER private key" ours pkey -in "$alg.key" -outform DER -out "$alg.key.der"
    check "$alg: DER public key from DER private key" \
        ours pkey -in "$alg.key.der" -inform DER -pubout -outform DER -out "$alg.pub.der"
    check "$alg: PEM and DER public keys agree" \
        bash -c "'$OPENSSL' pkey -pubin -in '$alg.pub' -outform DER -provider pqc_provider -provider base | cmp -s - '$alg.pub.der'"
done

for alg in $SIGS; do
    check "$alg: pkeyutl -sign" ours pkeyutl -sign -rawin -inkey "$alg.key" -in msg -out "$alg.sig"
    check "$alg: pkeyutl -verify" \
        ours pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg -sigfile "$alg.sig"
    check_fails "$alg: pkeyutl -verify rejects another message" \
        ours pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg2 -sigfile "$alg.sig"
    check "$alg: pkeyutl -sign with a context string" \
        ours pkeyutl -sign -rawin -inkey "$alg.key" -in msg -out "$alg.ctx.sig" \
            -pkeyopt hexcontext-string:01020304
    check "$alg: verify with the context string" \
        ours pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg -sigfile "$alg.ctx.sig" \
            -pkeyopt hexcontext-string:01020304
    check_fails "$alg: verify without the context string fails" \
        ours pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg -sigfile "$alg.ctx.sig"
done

if [ "$HAVE_ENCAP" = 1 ]; then
    for alg in $KEMS; do
        check "$alg: pkeyutl -encap" \
            ours pkeyutl -encap -pubin -inkey "$alg.pub" -out "$alg.ct" -secret "$alg.ss1"
        check "$alg: pkeyutl -decap" \
            ours pkeyutl -decap -inkey "$alg.key" -in "$alg.ct" -secret "$alg.ss2"
        check "$alg: shared secrets agree" cmp -s "$alg.ss1" "$alg.ss2"
    done
fi

# Certificates need more than the base provider has (a DRBG for the serial
# number, SHA-1 for the key identifiers, the file store), so the default
# provider is loaded too, with ours preferred. On 3.0 - 3.4 only ours has
# the algorithms anyway.
for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f; do
    check "$alg: self-signed certificate" \
        both req -x509 -new -key "$alg.key" -subj "/CN=$alg test" -days 1 -out "$alg.crt"
    check "$alg: certificate verifies" both verify -CAfile "$alg.crt" "$alg.crt"
    check "$alg: x509 -text" both x509 -in "$alg.crt" -noout -text
    grep -q "Signature Algorithm: $alg" "$W/out" || bad "$alg: certificate signature algorithm"
done

# The example configuration file loads both providers and prefers ours.
CNF="$HERE/../openssl.cnf.example"
check "openssl.cnf.example loads the provider" \
    env OPENSSL_CONF="$CNF" "$OPENSSL" list -providers
grep -q "pqc_provider" "$W/out" || bad "openssl.cnf.example: pqc_provider not loaded"
check "openssl.cnf.example: genpkey" \
    env OPENSSL_CONF="$CNF" "$OPENSSL" genpkey -algorithm ML-DSA-44 -out cnf.key
check "openssl.cnf.example: sign" \
    env OPENSSL_CONF="$CNF" "$OPENSSL" pkeyutl -sign -rawin -inkey cnf.key -in msg -out cnf.sig
check "openssl.cnf.example: verify" \
    env OPENSSL_CONF="$CNF" "$OPENSSL" pkeyutl -verify -rawin -inkey cnf.key -in msg -sigfile cnf.sig

# ---------------------------------------------------------------------------
# Cross-check against OpenSSL's own implementation (3.5+)
# ---------------------------------------------------------------------------
if [ "$CROSS" = 1 ]; then
    for alg in $KEMS $SIGS; do
        # OpenSSL reads our private key and derives the same public key.
        check "$alg: OpenSSL reads our private key" \
            theirs pkey -in "$alg.key" -pubout -out "$alg.pub.theirs"
        check "$alg: OpenSSL derives our public key" cmp -s "$alg.pub" "$alg.pub.theirs"
        # And the other way round with an OpenSSL key (OpenSSL writes the
        # seed and the expanded key; we use the expanded key).
        check "$alg: OpenSSL genpkey" theirs genpkey -algorithm "$alg" -out "$alg.okey"
        check "$alg: OpenSSL pubout" theirs pkey -in "$alg.okey" -pubout -out "$alg.opub"
        check "$alg: we read OpenSSL's public key" \
            ours pkey -pubin -in "$alg.opub" -pubout -out "$alg.opub.ours"
        check "$alg: public key survives our round trip" cmp -s "$alg.opub" "$alg.opub.ours"
    done

    for alg in $SIGS; do
        check "$alg: OpenSSL verifies our signature" \
            theirs pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg -sigfile "$alg.sig"
        check "$alg: OpenSSL verifies our context-string signature" \
            theirs pkeyutl -verify -rawin -pubin -inkey "$alg.pub" -in msg -sigfile "$alg.ctx.sig" \
                -pkeyopt hexcontext-string:01020304
        check "$alg: OpenSSL signs" \
            theirs pkeyutl -sign -rawin -inkey "$alg.okey" -in msg -out "$alg.osig"
        check "$alg: we verify OpenSSL's signature" \
            ours pkeyutl -verify -rawin -pubin -inkey "$alg.opub" -in msg -sigfile "$alg.osig"
        check_fails "$alg: we reject OpenSSL's signature on another message" \
            ours pkeyutl -verify -rawin -pubin -inkey "$alg.opub" -in msg2 -sigfile "$alg.osig"
        check "$alg: we sign with OpenSSL's private key" \
            ours pkeyutl -sign -rawin -inkey "$alg.okey" -in msg -out "$alg.xsig"
        check "$alg: OpenSSL verifies it" \
            theirs pkeyutl -verify -rawin -pubin -inkey "$alg.opub" -in msg -sigfile "$alg.xsig"
    done

    for alg in $KEMS; do
        check "$alg: OpenSSL encapsulates to our key" \
            theirs pkeyutl -encap -pubin -inkey "$alg.pub" -out "$alg.oct" -secret "$alg.oss1"
        check "$alg: we decapsulate" \
            ours pkeyutl -decap -inkey "$alg.key" -in "$alg.oct" -secret "$alg.oss2"
        check "$alg: secrets agree (OpenSSL -> libpqc)" cmp -s "$alg.oss1" "$alg.oss2"
        check "$alg: we encapsulate to OpenSSL's key" \
            ours pkeyutl -encap -pubin -inkey "$alg.opub" -out "$alg.xct" -secret "$alg.xss1"
        check "$alg: OpenSSL decapsulates" \
            theirs pkeyutl -decap -inkey "$alg.okey" -in "$alg.xct" -secret "$alg.xss2"
        check "$alg: secrets agree (libpqc -> OpenSSL)" cmp -s "$alg.xss1" "$alg.xss2"
        check "$alg: OpenSSL encapsulates to its own key" \
            theirs pkeyutl -encap -pubin -inkey "$alg.opub" -out "$alg.oct2" -secret "$alg.oss3"
        check "$alg: we decapsulate with OpenSSL's private key" \
            ours pkeyutl -decap -inkey "$alg.okey" -in "$alg.oct2" -secret "$alg.oss4"
        check "$alg: secrets agree (OpenSSL's key in libpqc)" cmp -s "$alg.oss3" "$alg.oss4"
        check "$alg: OpenSSL decapsulates with our private key" \
            theirs pkeyutl -decap -inkey "$alg.key" -in "$alg.ct" -secret "$alg.ss3"
        check "$alg: secrets agree (our key in OpenSSL)" cmp -s "$alg.ss1" "$alg.ss3"
    done

    for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f; do
        check "$alg: OpenSSL verifies our certificate" \
            theirs verify -CAfile "$alg.crt" "$alg.crt"
        check "$alg: OpenSSL makes a certificate" \
            theirs req -x509 -new -key "$alg.okey" -subj "/CN=$alg openssl" -days 1 -out "$alg.ocrt"
        check "$alg: we verify OpenSSL's certificate" \
            both verify -CAfile "$alg.ocrt" "$alg.ocrt"
    done

    # Both providers loaded: -propquery selects ours.
    check "both providers list ML-KEM-768" both list -kem-algorithms
    grep -q "pqc_provider" "$W/out" || bad "ML-KEM-768 from pqc_provider not listed with both loaded"
    for alg in ML-KEM-768 ML-DSA-65; do
        check "$alg: genpkey with both providers loaded" \
            "$OPENSSL" genpkey -algorithm "$alg" -out "$alg.both" \
                -provider pqc_provider -provider default -propquery "provider=libpqc-dyber"
        check "$alg: and it is readable by either" theirs pkey -in "$alg.both" -noout
    done
    check "ML-DSA-65: sign with both loaded, ours preferred" \
        both pkeyutl -sign -rawin -inkey ML-DSA-65.both -in msg -out both.sig
    check "ML-DSA-65: OpenSSL verifies it" \
        theirs pkeyutl -verify -rawin -inkey ML-DSA-65.both -in msg -sigfile both.sig
fi

echo
echo "openssl CLI: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
