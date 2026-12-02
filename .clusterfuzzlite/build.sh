#!/bin/bash -eu
# libpqc-dyber - Post-Quantum Cryptography Library
# Copyright (c) 2024-2026 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Builds the fuzz targets in tests/fuzz for ClusterFuzzLite and OSS-Fuzz.
# The build environment supplies CC, CFLAGS (sanitizer and coverage
# instrumentation), CXX and LIB_FUZZING_ENGINE; the library is built with
# those flags and each target is linked with $CXX, as libFuzzer, AFL++ and
# honggfuzz all require.

cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DPQC_BUILD_SHARED=OFF \
  -DPQC_BUILD_STATIC=ON \
  -DPQC_BUILD_TESTS=OFF \
  -DPQC_BUILD_BENCHMARKS=OFF \
  -DPQC_BUILD_CLI=OFF \
  -DPQC_BUILD_FUZZERS=OFF
cmake --build build-fuzz --target pqc_static

lib=$(find build-fuzz -maxdepth 2 -name 'libpqc*.a' | head -n 1)
test -n "$lib"

for fz in fuzz_sig_verify fuzz_kem fuzz_key_decode; do
  $CC $CFLAGS -Iinclude -Ibuild-fuzz/include -c "tests/fuzz/$fz.c" -o "build-fuzz/$fz.o"
  $CXX $CXXFLAGS "build-fuzz/$fz.o" -o "$OUT/$fz" $LIB_FUZZING_ENGINE "$lib"
done
