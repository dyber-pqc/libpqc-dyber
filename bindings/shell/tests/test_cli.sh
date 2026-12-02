#!/bin/sh
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Tests for the shell interface, pqc-cli (bindings/shell/pqc_cli.c).
#
#   sh bindings/shell/tests/test_cli.sh [path/to/pqc-cli]
#
# The CLI comes from $1, else $PQC_CLI, else `pqc-cli` on PATH. POSIX sh;
# needs only cmp, dd, od, grep and mktemp. Exits non-zero on the first
# failure.

set -eu

CLI="${1:-${PQC_CLI:-pqc-cli}}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT INT TERM

pass=0
ok()   { pass=$((pass + 1)); echo "ok $pass - $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

# Run the CLI quietly; its exit status is the result.
run() { "$CLI" "$@" >"$T/out" 2>"$T/err"; }

# Flip the lowest bit of the byte at offset $2 of file $1, in place.
flip_byte() {
    v=$(od -An -tu1 -j "$2" -N1 "$1" | tr -d ' ')
    v=$((v ^ 1))
    # shellcheck disable=SC2059
    printf "\\$(printf '%03o' "$v")" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

size() { wc -c <"$1" | tr -d ' '; }

# --- init / version -------------------------------------------------------
run version || fail "version"
grep -Eq '^libpqc-dyber [0-9]+\.[0-9]+\.[0-9]+' "$T/out" || fail "version output: $(cat "$T/out")"
ok "library initialises and reports its version"

# --- enumeration ----------------------------------------------------------
run algorithms || fail "algorithms"
grep -qx '  ML-KEM-768' "$T/out" || fail "ML-KEM-768 not listed"
grep -qx '  ML-DSA-65' "$T/out" || fail "ML-DSA-65 not listed"
run algorithms --kem || fail "algorithms --kem"
grep -qx 'ML-KEM-768' "$T/out" || fail "ML-KEM-768 not in --kem"
grep -qx 'ML-DSA-65' "$T/out" && fail "ML-DSA-65 in --kem"
[ "$(wc -l <"$T/out")" -gt 0 ] || fail "empty --kem list"
run algorithms --sig || fail "algorithms --sig"
grep -qx 'ML-DSA-65' "$T/out" || fail "ML-DSA-65 not in --sig"
grep -qx 'LMS-SHA256-H10' "$T/out" || fail "LMS-SHA256-H10 not in --sig"
grep -qx 'ML-KEM-768' "$T/out" && fail "ML-KEM-768 in --sig"
run algorithms --kem --sig && fail "--kem --sig accepted"
ok "algorithm enumeration"

# --- ML-KEM-768 -----------------------------------------------------------
A=ML-KEM-768
run keygen $A --pk "$T/pk" --sk "$T/sk" || fail "kem keygen"
[ "$(size "$T/pk")" -eq 1184 ] || fail "pk size $(size "$T/pk")"
[ "$(size "$T/sk")" -eq 2400 ] || fail "sk size $(size "$T/sk")"
run encaps $A --pk "$T/pk" --ct "$T/ct" --ss "$T/ss1" || fail "encaps"
[ "$(size "$T/ct")" -eq 1088 ] || fail "ct size $(size "$T/ct")"
[ "$(size "$T/ss1")" -eq 32 ] || fail "ss size $(size "$T/ss1")"
run decaps $A --sk "$T/sk" --ct "$T/ct" --ss "$T/ss2" || fail "decaps"
cmp -s "$T/ss1" "$T/ss2" || fail "shared secrets differ"
ok "ML-KEM-768 round trip"

# Secret keys and shared secrets are owner-only; an existing file is
# narrowed to 0600 before the secret is written into it.
perms() { ls -ln "$1" | cut -c1-10; }
[ "$(perms "$T/sk")" = "-rw-------" ] || fail "sk mode $(perms "$T/sk")"
[ "$(perms "$T/ss2")" = "-rw-------" ] || fail "ss mode $(perms "$T/ss2")"
case "$(perms "$T/pk")" in -rw-------|-rw-r--r--|-rw-r-----) ;; *) fail "pk mode $(perms "$T/pk")" ;; esac
: >"$T/sk_old"
chmod 644 "$T/sk_old"
run keygen $A --pk "$T/pk_old" --sk "$T/sk_old" || fail "keygen over an existing file"
[ "$(perms "$T/sk_old")" = "-rw-------" ] || fail "existing sk left at $(perms "$T/sk_old")"
ok "secret outputs are created owner-only"

# Implicit rejection: a modified ciphertext still decapsulates, to a
# different secret.
for off in 0 543 1087; do
    cp "$T/ct" "$T/ct_bad"
    flip_byte "$T/ct_bad" $off
    cmp -s "$T/ct" "$T/ct_bad" && fail "flip_byte did nothing"
    run decaps $A --sk "$T/sk" --ct "$T/ct_bad" --ss "$T/ss_bad" || fail "decaps of tampered ct"
    [ "$(size "$T/ss_bad")" -eq 32 ] || fail "tampered ss size"
    cmp -s "$T/ss1" "$T/ss_bad" && fail "tampered ciphertext (byte $off) gave the same secret"
done
ok "ML-KEM-768 tampered ciphertext gives a different secret"

# Wrong-length inputs are refused before they reach the library.
dd if="$T/ct" of="$T/ct_short" bs=1 count=1087 2>/dev/null
run decaps $A --sk "$T/sk" --ct "$T/ct_short" --ss "$T/x" && fail "short ciphertext accepted"
grep -q "must be 1088 bytes" "$T/err" || fail "short ciphertext message: $(cat "$T/err")"
dd if="$T/pk" of="$T/pk_short" bs=1 count=100 2>/dev/null
run encaps $A --pk "$T/pk_short" --ct "$T/x" --ss "$T/y" && fail "short public key accepted"
cat "$T/sk" "$T/sk" >"$T/sk_long"
run decaps $A --sk "$T/sk_long" --ct "$T/ct" --ss "$T/x" && fail "long secret key accepted"
ok "KEM rejects wrong-length key and ciphertext files"

# --- ML-DSA-65 ------------------------------------------------------------
A=ML-DSA-65
printf 'libpqc-dyber shell binding test\n' >"$T/msg"
run keygen $A --pk "$T/spk" --sk "$T/ssk" || fail "sig keygen"
[ "$(size "$T/spk")" -eq 1952 ] || fail "ML-DSA-65 pk size"
[ "$(size "$T/ssk")" -eq 4032 ] || fail "ML-DSA-65 sk size"
cp "$T/ssk" "$T/ssk_before"
run sign $A --sk "$T/ssk" --msg "$T/msg" --sig "$T/sig" || fail "sign"
cmp -s "$T/ssk" "$T/ssk_before" || fail "stateless sign modified the key file"
[ "$(size "$T/sig")" -eq 3309 ] || fail "ML-DSA-65 signature size $(size "$T/sig")"
run verify $A --pk "$T/spk" --msg "$T/msg" --sig "$T/sig" || fail "verify"
grep -q "VALID" "$T/out" || fail "verify output"

cp "$T/msg" "$T/msg_bad"
flip_byte "$T/msg_bad" 3
run verify $A --pk "$T/spk" --msg "$T/msg_bad" --sig "$T/sig" && fail "tampered message verified"
grep -q "INVALID" "$T/out" || fail "tampered message output"
cp "$T/sig" "$T/sig_bad"
flip_byte "$T/sig_bad" 100
run verify $A --pk "$T/spk" --msg "$T/msg" --sig "$T/sig_bad" && fail "tampered signature verified"
: >"$T/empty"
run verify $A --pk "$T/spk" --msg "$T/msg" --sig "$T/empty" && fail "empty signature verified"
run sign $A --sk "$T/ssk" --msg "$T/empty" --sig "$T/sig_e" || fail "sign empty message"
run verify $A --pk "$T/spk" --msg "$T/empty" --sig "$T/sig_e" || fail "verify empty message"
ok "ML-DSA-65 sign/verify; tampered message and signature rejected"

# --- LMS-SHA256-H10 (stateful) ---------------------------------------------
A=LMS-SHA256-H10
run keygen $A --pk "$T/lpk" --sk "$T/lsk" || fail "LMS keygen"
cp "$T/lsk" "$T/lsk0"
run sign $A --sk "$T/lsk" --msg "$T/msg" --sig "$T/lsig1" || fail "LMS sign 1"
grep -q "updated" "$T/out" || fail "LMS sign 1 output"
cmp -s "$T/lsk" "$T/lsk0" && fail "LMS secret key file not advanced"
cp "$T/lsk" "$T/lsk1"
run sign $A --sk "$T/lsk" --msg "$T/msg" --sig "$T/lsig2" || fail "LMS sign 2"
cmp -s "$T/lsk" "$T/lsk1" && fail "LMS secret key file not advanced again"
cmp -s "$T/lsig1" "$T/lsig2" && fail "two LMS signatures are identical"
[ -e "$T/lsk.tmp" ] && fail "temporary key file left behind"
run verify $A --pk "$T/lpk" --msg "$T/msg" --sig "$T/lsig1" || fail "LMS verify 1"
run verify $A --pk "$T/lpk" --msg "$T/msg" --sig "$T/lsig2" || fail "LMS verify 2"
run verify $A --pk "$T/lpk" --msg "$T/msg_bad" --sig "$T/lsig1" && fail "LMS tampered message verified"
ok "LMS-SHA256-H10 stateful signing advances the key file"

# --- unknown algorithm ------------------------------------------------------
for cmd in keygen encaps decaps sign verify; do
    run $cmd NOT-AN-ALGORITHM --pk "$T/pk" --sk "$T/sk" --ct "$T/ct" \
        --ss "$T/x" --msg "$T/msg" --sig "$T/sig" && fail "$cmd accepted an unknown algorithm"
    grep -Eq "unknown algorithm|unsupported .*algorithm" "$T/err" || fail "$cmd message: $(cat "$T/err")"
done
run frobnicate && fail "unknown command accepted"
run && fail "no command accepted"
ok "unknown algorithms and commands are errors"

echo "all $pass tests passed"
