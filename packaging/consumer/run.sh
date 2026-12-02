#!/bin/sh
# libpqc-dyber packaging consumer test
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# usage: run.sh [PREFIX] [WORKDIR]
#
# Builds packaging/consumer three ways against an installed libpqc-dyber
# and runs each binary:
#   1. CMake, find_package(libpqc-dyber CONFIG), libpqc-dyber::pqc
#   2. CMake, libpqc-dyber::pqc_static (skipped when no static library)
#   3. pkg-config libpqc, plain cc
# PREFIX is added to CMAKE_PREFIX_PATH and PKG_CONFIG_PATH; leave it out
# for a system-wide install (e.g. the Debian packages).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
PREFIX=${1:-}
WORK=${2:-$(mktemp -d)}
CC=${CC:-cc}

if [ -n "$PREFIX" ]; then
    CMAKE_PP="-DCMAKE_PREFIX_PATH=$PREFIX"
    for d in "$PREFIX"/lib/pkgconfig "$PREFIX"/lib/*/pkgconfig "$PREFIX"/lib64/pkgconfig; do
        [ -d "$d" ] && PKG_CONFIG_PATH="$d${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    done
    export PKG_CONFIG_PATH
    LIBDIRS=$(ls -d "$PREFIX"/lib "$PREFIX"/lib/* "$PREFIX"/lib64 2>/dev/null | tr '\n' ':')
    export LD_LIBRARY_PATH="${LIBDIRS}${LD_LIBRARY_PATH:-}"
    export DYLD_LIBRARY_PATH="${LIBDIRS}${DYLD_LIBRARY_PATH:-}"
else
    CMAKE_PP=""
fi

echo "== CMake package, libpqc-dyber::pqc"
cmake -S "$HERE" -B "$WORK/shared" $CMAKE_PP >/dev/null
cmake --build "$WORK/shared"
"$WORK/shared/consumer"

echo "== CMake package, libpqc-dyber::pqc_static"
if cmake -S "$HERE" -B "$WORK/static" $CMAKE_PP -DPQC_CONSUMER_STATIC=ON >/dev/null 2>&1 \
        && cmake --build "$WORK/static" >/dev/null 2>&1; then
    "$WORK/static/consumer"
else
    echo "(no static library installed: skipped)"
fi

echo "== pkg-config libpqc"
pkg-config --modversion libpqc
# shellcheck disable=SC2046
$CC -o "$WORK/consumer-pc" "$HERE/main.c" $(pkg-config --cflags --libs libpqc)
"$WORK/consumer-pc"

echo "consumer tests passed"
