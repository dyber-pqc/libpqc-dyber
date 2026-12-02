#!/bin/sh
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build the JNI library (libpqc_jni.so / libpqc_jni.dylib) that the Java,
# Kotlin and Scala bindings load with System.loadLibrary("pqc_jni").
#
#   bindings/java/build-jni.sh [output-dir]
#
# Needs JAVA_HOME (a JDK), a C compiler (CC, default cc) and an installed
# libpqc (headers and library on the default search paths, or in
# PQC_PREFIX/include and PQC_PREFIX/lib). The library lands in output-dir
# (default: this directory); pass that directory to the JVM with
# -Djava.library.path=<output-dir>.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here}
cc=${CC:-cc}
: "${JAVA_HOME:?JAVA_HOME must point to a JDK}"

case "$(uname -s)" in
    Darwin) plat=darwin; lib=libpqc_jni.dylib; shared="-dynamiclib" ;;
    *)      plat=linux;  lib=libpqc_jni.so;    shared="-shared" ;;
esac

extra=""
if [ -n "${PQC_PREFIX:-}" ]; then
    extra="-I$PQC_PREFIX/include -L$PQC_PREFIX/lib -Wl,-rpath,$PQC_PREFIX/lib"
fi

mkdir -p "$out"
# shellcheck disable=SC2086
"$cc" $shared -fPIC -O2 -std=c11 -Wall -Wextra \
    -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$plat" \
    -I"$here/src/main/native" \
    $extra \
    "$here/src/main/native/com_dyber_pqc_PQC.c" \
    -o "$out/$lib" -lpqc
echo "built $out/$lib"
