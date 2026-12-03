#!/bin/sh
# CMake install (shared+static, shared only, static only) and the consumer
# test against each: find_package(libpqc-dyber CONFIG) and pkg-config.
set -eu
. /src/packaging/tests/common.sh

apt_install ca-certificates cmake ninja-build make gcc libc6-dev pkgconf
copy_tree /w

for cfg in both shared static; do
    case $cfg in
        both)   opts="-DPQC_BUILD_SHARED=ON -DPQC_BUILD_STATIC=ON" ;;
        shared) opts="-DPQC_BUILD_SHARED=ON -DPQC_BUILD_STATIC=OFF -DPQC_BUILD_CLI=OFF" ;;
        static) opts="-DPQC_BUILD_SHARED=OFF -DPQC_BUILD_STATIC=ON" ;;
    esac
    echo "=== install: $cfg"
    # shellcheck disable=SC2086
    cmake -S /w -B "/b-$cfg" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="/opt/$cfg" -DPQC_BUILD_TESTS=OFF \
        -DPQC_BUILD_BENCHMARKS=OFF $opts >/dev/null
    cmake --build "/b-$cfg" >/dev/null
    cmake --install "/b-$cfg" >/dev/null
    find "/opt/$cfg" -type f | sort
    sh /w/packaging/consumer/run.sh "/opt/$cfg" "/c-$cfg"
done
echo "cmake packaging test passed"
